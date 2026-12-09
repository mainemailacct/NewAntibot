package transport

import (
	"bytes"
	"strconv"
	"strings"

	"antibot/decision/signal"
)

type h1State uint8

const (
	h1Head      h1State = iota // accumulating a request head
	h1Body                     // skipping a Content-Length body
	h1ChunkSize                // reading a chunk-size line
	h1ChunkData                // skipping chunk data
	h1ChunkEnd                 // expecting CRLF after chunk data
	h1Trailers                 // skipping trailer lines up to the blank line
	h1Dead                     // gave up (malformed, upgraded, oversized)
)

var crlfcrlf = []byte("\r\n\r\n")

// h1Parser passively parses the client byte stream of an HTTP/1.1 connection
// into ordered request heads. It is fed from the single reader goroutine.
type h1Parser struct {
	ci     *ConnInfo
	maxHdr int

	state  h1State
	buf    []byte // partial head
	remain int64  // body/chunk bytes left to skip

	// chunked framing helpers
	lineLen  int // bytes on the current line (excluding CR)
	chunkVal int64
	inExt    bool
	gotDigit bool
	crSeen   int // bytes of the CRLF after chunk data already consumed
}

func newH1Parser(ci *ConnInfo, maxHdr int) *h1Parser {
	ci.seq = true
	return &h1Parser{ci: ci, maxHdr: maxHdr}
}

func (p *h1Parser) feed(b []byte) {
	for len(b) > 0 {
		switch p.state {
		case h1Dead:
			return
		case h1Head:
			b = p.feedHead(b)
		case h1Body:
			n := int64(len(b))
			if n > p.remain {
				n = p.remain
			}
			b = b[n:]
			p.remain -= n
			if p.remain == 0 {
				p.state = h1Head
			}
		case h1ChunkSize:
			b = p.feedChunkSize(b)
		case h1ChunkData:
			n := int64(len(b))
			if n > p.remain {
				n = p.remain
			}
			b = b[n:]
			p.remain -= n
			if p.remain == 0 {
				p.state, p.crSeen = h1ChunkEnd, 0
			}
		case h1ChunkEnd:
			want := "\r\n"[p.crSeen]
			if b[0] != want {
				p.state = h1Dead
				return
			}
			b = b[1:]
			p.crSeen++
			if p.crSeen == 2 {
				p.startChunkSize()
			}
		case h1Trailers:
			b = p.feedTrailers(b)
		}
	}
}

func (p *h1Parser) startChunkSize() {
	p.state = h1ChunkSize
	p.chunkVal, p.inExt, p.gotDigit = 0, false, false
}

func (p *h1Parser) feedChunkSize(b []byte) []byte {
	for i, c := range b {
		switch {
		case c == '\n':
			if !p.gotDigit {
				p.state = h1Dead
				return nil
			}
			if p.chunkVal == 0 {
				p.state, p.lineLen = h1Trailers, 0
			} else {
				p.state, p.remain = h1ChunkData, p.chunkVal
			}
			return b[i+1:]
		case c == '\r':
		case p.inExt:
		case c == ';' || c == ' ' || c == '\t':
			p.inExt = true
		default:
			var d int64
			switch {
			case c >= '0' && c <= '9':
				d = int64(c - '0')
			case c >= 'a' && c <= 'f':
				d = int64(c-'a') + 10
			case c >= 'A' && c <= 'F':
				d = int64(c-'A') + 10
			default:
				p.state = h1Dead
				return nil
			}
			p.chunkVal = p.chunkVal<<4 | d
			p.gotDigit = true
			if p.chunkVal > 1<<40 {
				p.state = h1Dead
				return nil
			}
		}
	}
	return nil
}

func (p *h1Parser) feedTrailers(b []byte) []byte {
	for i, c := range b {
		switch c {
		case '\n':
			if p.lineLen == 0 {
				p.state = h1Head
				return b[i+1:]
			}
			p.lineLen = 0
		case '\r':
		default:
			p.lineLen++
			if p.lineLen > p.maxHdr {
				p.state = h1Dead
				return nil
			}
		}
	}
	return nil
}

// feedHead consumes head bytes and returns the unconsumed remainder.
func (p *h1Parser) feedHead(b []byte) []byte {
	if len(p.buf) == 0 {
		// Tolerate empty lines before a request line (RFC 9112 §2.2).
		for len(b) > 0 && (b[0] == '\r' || b[0] == '\n') {
			b = b[1:]
		}
		if len(b) == 0 {
			return nil
		}
		if i := bytes.Index(b, crlfcrlf); i >= 0 {
			if i+4 > p.maxHdr {
				p.state = h1Dead
				return nil
			}
			p.finishHead(b[:i+2])
			return b[i+4:]
		}
	}
	start := len(p.buf)
	if len(p.buf)+len(b) > p.maxHdr+3 {
		p.state = h1Dead
		p.buf = nil
		return nil
	}
	p.buf = append(p.buf, b...)
	from := start - 3
	if from < 0 {
		from = 0
	}
	i := bytes.Index(p.buf[from:], crlfcrlf)
	if i < 0 {
		return nil
	}
	end := from + i
	consumed := end + 4 - start // bytes of b that belong to this head
	head := p.buf[:end+2]
	p.finishHead(head)
	p.buf = p.buf[:0]
	if cap(p.buf) > 16<<10 {
		p.buf = nil
	}
	return b[consumed:]
}

// finishHead parses head (request line + header lines, each ending in CRLF,
// without the final blank line) and sets up body skipping.
func (p *h1Parser) finishHead(head []byte) {
	s := string(head) // one allocation; all names/values are substrings
	nl := strings.IndexByte(s, '\n')
	if nl < 0 {
		p.state = h1Dead
		return
	}
	line := strings.TrimSuffix(s[:nl], "\r")
	sp1 := strings.IndexByte(line, ' ')
	sp2 := strings.LastIndexByte(line, ' ')
	if sp1 <= 0 || sp2 <= sp1 {
		p.state = h1Dead
		return
	}
	method, target := line[:sp1], line[sp1+1:sp2]

	headers := make([]signal.Header, 0, strings.Count(s, "\n"))
	var clen int64
	var hasCL, chunked, upgrade bool
	rest := s[nl+1:]
	for len(rest) > 0 {
		i := strings.IndexByte(rest, '\n')
		if i < 0 {
			i = len(rest)
		}
		l := strings.TrimSuffix(rest[:i], "\r")
		if i < len(rest) {
			rest = rest[i+1:]
		} else {
			rest = ""
		}
		if l == "" {
			continue
		}
		if l[0] == ' ' || l[0] == '\t' { // obsolete line folding
			if n := len(headers); n > 0 {
				headers[n-1].Value += " " + strings.TrimSpace(l)
			}
			continue
		}
		c := strings.IndexByte(l, ':')
		if c <= 0 {
			p.state = h1Dead
			return
		}
		name, val := l[:c], strings.Trim(l[c+1:], " \t")
		headers = append(headers, signal.Header{Name: name, Value: val})
		switch {
		case len(name) == 14 && strings.EqualFold(name, "content-length"):
			n, err := strconv.ParseInt(val, 10, 64)
			if err != nil || n < 0 {
				p.state = h1Dead
				return
			}
			clen, hasCL = n, true
		case len(name) == 17 && strings.EqualFold(name, "transfer-encoding"):
			if strings.Contains(strings.ToLower(val), "chunked") {
				chunked = true
			}
		case len(name) == 7 && strings.EqualFold(name, "upgrade"):
			upgrade = true
		}
	}
	p.ci.push(capEntry{method: method, target: target, headers: headers})

	switch {
	case upgrade || method == "CONNECT":
		p.state = h1Dead
	case chunked:
		p.startChunkSize()
	case hasCL && clen > 0:
		p.state, p.remain = h1Body, clen
	default:
		p.state = h1Head
	}
}
