package transport

import (
	"golang.org/x/net/http2/hpack"

	"antibot/decision/signal"
)

const (
	h2FrameData         = 0x0
	h2FrameHeaders      = 0x1
	h2FrameContinuation = 0x9

	h2FlagEndHeaders = 0x4
	h2FlagPadded     = 0x8
	h2FlagPriority   = 0x20

	h2MaxRecordedFrames = 128  // frames kept before the first HEADERS
	h2MaxRecordedBytes  = 4096 // payload copy cap per recorded frame
	h2MaxFrame          = 1 << 16
)

const h2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

type h2State uint8

const (
	h2StPreface h2State = iota
	h2StFrameHdr
	h2StPayload
	h2StDead
)

// h2Parser passively parses the client byte stream of an HTTP/2 connection:
// it records the frames preceding the first HEADERS frame and decodes every
// header block with its own HPACK decoder (which tracks the client's dynamic
// table exactly as the real server's decoder does).
type h2Parser struct {
	ci     *ConnInfo
	maxHdr int
	dec    *hpack.Decoder

	state    h2State
	prefaceN int
	hdr      [9]byte
	hdrN     int

	ftype, flags uint8
	sid          uint32
	plen, got    int
	collect      bool
	payload      []byte

	recording bool
	frames    []signal.H2Frame

	inBlock    bool
	blockSID   uint32
	block      []byte
	lastStream uint32

	// filled by the hpack emit callback
	method, path string
	headers      []signal.Header
	pseudo       []string
}

func newH2Parser(ci *ConnInfo, maxHdr int) *h2Parser {
	p := &h2Parser{ci: ci, maxHdr: maxHdr, recording: true}
	p.dec = hpack.NewDecoder(4096, p.emit)
	p.dec.SetMaxStringLength(maxHdr)
	return p
}

func (p *h2Parser) emit(f hpack.HeaderField) {
	if len(f.Name) > 0 && f.Name[0] == ':' {
		p.pseudo = append(p.pseudo, f.Name)
		switch f.Name {
		case ":method":
			p.method = f.Value
		case ":path":
			p.path = f.Value
		}
		return
	}
	p.headers = append(p.headers, signal.Header{Name: f.Name, Value: f.Value})
}

func (p *h2Parser) feed(b []byte) {
	for len(b) > 0 {
		switch p.state {
		case h2StDead:
			return
		case h2StPreface:
			n := len(h2Preface) - p.prefaceN
			if n > len(b) {
				n = len(b)
			}
			if string(b[:n]) != h2Preface[p.prefaceN:p.prefaceN+n] {
				p.die()
				return
			}
			b = b[n:]
			p.prefaceN += n
			if p.prefaceN == len(h2Preface) {
				p.state = h2StFrameHdr
			}
		case h2StFrameHdr:
			n := copy(p.hdr[p.hdrN:], b)
			p.hdrN += n
			b = b[n:]
			if p.hdrN < 9 {
				return
			}
			p.hdrN = 0
			p.plen = int(p.hdr[0])<<16 | int(p.hdr[1])<<8 | int(p.hdr[2])
			p.ftype, p.flags = p.hdr[3], p.hdr[4]
			p.sid = (uint32(p.hdr[5])<<24 | uint32(p.hdr[6])<<16 | uint32(p.hdr[7])<<8 | uint32(p.hdr[8])) & 0x7fffffff
			p.collect = p.recording || p.ftype == h2FrameHeaders || p.ftype == h2FrameContinuation
			if p.collect && p.plen > h2MaxFrame {
				p.die()
				return
			}
			p.got = 0
			p.payload = p.payload[:0]
			if p.plen == 0 {
				p.frameDone()
			} else {
				p.state = h2StPayload
			}
		case h2StPayload:
			n := p.plen - p.got
			if n > len(b) {
				n = len(b)
			}
			if p.collect {
				p.payload = append(p.payload, b[:n]...)
			}
			p.got += n
			b = b[n:]
			if p.got == p.plen {
				p.frameDone()
			}
		}
	}
}

func (p *h2Parser) die() {
	p.state = h2StDead
	p.payload, p.block, p.frames = nil, nil, nil
	if p.recording {
		p.recording = false
		p.ci.setFrames(nil)
	}
}

func (p *h2Parser) frameDone() {
	p.state = h2StFrameHdr
	if p.recording {
		cp := p.payload
		if len(cp) > h2MaxRecordedBytes {
			cp = cp[:h2MaxRecordedBytes]
		}
		p.frames = append(p.frames, signal.H2Frame{
			Type: p.ftype, Flags: p.flags, StreamID: p.sid,
			Payload: append([]byte(nil), cp...),
		})
		if p.ftype == h2FrameHeaders || len(p.frames) >= h2MaxRecordedFrames {
			p.recording = false
			p.ci.setFrames(p.frames)
			p.frames = nil
		}
	}
	switch p.ftype {
	case h2FrameHeaders:
		p.onHeaders()
	case h2FrameContinuation:
		if !p.inBlock || p.sid != p.blockSID {
			return // protocol error; the real server will tear the conn down
		}
		if len(p.block)+len(p.payload) > p.maxHdr {
			p.die()
			return
		}
		p.block = append(p.block, p.payload...)
		if p.flags&h2FlagEndHeaders != 0 {
			p.inBlock = false
			p.decode(p.block, p.blockSID)
		}
	}
}

func (p *h2Parser) onHeaders() {
	frag := p.payload
	if p.flags&h2FlagPadded != 0 {
		if len(frag) < 1 {
			p.die()
			return
		}
		pad := int(frag[0])
		frag = frag[1:]
		if pad > len(frag) {
			p.die()
			return
		}
		frag = frag[:len(frag)-pad]
	}
	if p.flags&h2FlagPriority != 0 {
		if len(frag) < 5 {
			p.die()
			return
		}
		frag = frag[5:]
	}
	if p.flags&h2FlagEndHeaders != 0 {
		p.inBlock = false
		p.decode(frag, p.sid)
		return
	}
	if len(frag) > p.maxHdr {
		p.die()
		return
	}
	p.inBlock, p.blockSID = true, p.sid
	p.block = append(p.block[:0], frag...)
}

// decode decodes one complete header block and queues it as a request unless
// it is a trailer block (stream already seen). Decoding always happens so the
// HPACK dynamic table stays in sync with the client's encoder.
func (p *h2Parser) decode(block []byte, sid uint32) {
	p.method, p.path = "", ""
	p.headers = make([]signal.Header, 0, 16)
	p.pseudo = make([]string, 0, 4)
	_, err := p.dec.Write(block)
	if err == nil {
		err = p.dec.Close()
	}
	headers, pseudo, method, path := p.headers, p.pseudo, p.method, p.path
	p.headers, p.pseudo = nil, nil
	if err != nil {
		p.die()
		return
	}
	if sid <= p.lastStream {
		return // trailers
	}
	p.lastStream = sid
	if method == "" {
		return
	}
	p.ci.push(capEntry{method: method, target: path, headers: headers, pseudo: pseudo})
}
