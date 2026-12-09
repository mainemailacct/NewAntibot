package transport

import (
	"errors"
	"fmt"
	"io"
	"net"
)

const (
	recordTypeHandshake  = 22
	maxRecordLen         = 1 << 14 // TLS plaintext record limit
	maxClientHello       = 64 << 10
	handshakeClientHello = 1
)

// errNotTLS is returned when the first bytes are not a TLS handshake record.
var errNotTLS = errors.New("transport: not a TLS handshake record")

// peekClientHello reads TLS records from c until the complete ClientHello
// handshake message has been buffered. It returns the handshake message
// (starting at the HandshakeType byte, reassembled across records) and a conn
// that replays every byte consumed so far before reading from c.
func peekClientHello(c net.Conn) (hello []byte, replay net.Conn, err error) {
	buf := make([]byte, 0, 2048)
	// fill ensures len(buf) >= n.
	fill := func(n int) error {
		for len(buf) < n {
			if cap(buf)-len(buf) < 512 {
				nb := make([]byte, len(buf), 2*cap(buf)+512)
				copy(nb, buf)
				buf = nb
			}
			m, err := c.Read(buf[len(buf):cap(buf)])
			buf = buf[:len(buf)+m]
			if err != nil && len(buf) < n {
				if errors.Is(err, io.EOF) {
					err = io.ErrUnexpectedEOF
				}
				return err
			}
		}
		return nil
	}

	var hs []byte // handshake bytes reassembled so far
	total := -1   // full ClientHello length once known
	pos := 0      // parse offset in buf
	for total < 0 || len(hs) < total {
		if err := fill(pos + 5); err != nil {
			return nil, nil, fmt.Errorf("transport: reading record header: %w", err)
		}
		if buf[pos] != recordTypeHandshake || buf[pos+1] != 3 {
			return nil, nil, errNotTLS
		}
		n := int(buf[pos+3])<<8 | int(buf[pos+4])
		if n == 0 || n > maxRecordLen {
			return nil, nil, fmt.Errorf("transport: bad record length %d", n)
		}
		if err := fill(pos + 5 + n); err != nil {
			return nil, nil, fmt.Errorf("transport: reading record body: %w", err)
		}
		hs = append(hs, buf[pos+5:pos+5+n]...)
		pos += 5 + n
		if total < 0 && len(hs) >= 4 {
			if hs[0] != handshakeClientHello {
				return nil, nil, errors.New("transport: first handshake message is not a ClientHello")
			}
			total = 4 + (int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3]))
			if total > maxClientHello {
				return nil, nil, fmt.Errorf("transport: ClientHello too large (%d bytes)", total)
			}
			if total < 4+2+32+1 { // version + random + session id length
				return nil, nil, errors.New("transport: ClientHello too short")
			}
		}
		if len(hs) > maxClientHello+maxRecordLen {
			return nil, nil, errors.New("transport: ClientHello too large")
		}
	}
	return hs[:total:total], &replayConn{Conn: c, pending: buf}, nil
}

// replayConn returns buffered bytes before reading from the embedded Conn.
type replayConn struct {
	net.Conn
	pending []byte
}

func (r *replayConn) Read(p []byte) (int, error) {
	if len(r.pending) > 0 {
		n := copy(p, r.pending)
		r.pending = r.pending[n:]
		if len(r.pending) == 0 {
			r.pending = nil
		}
		return n, nil
	}
	return r.Conn.Read(p)
}
