package transport

import (
	"crypto/tls"
	"net"
)

// tapConn wraps the decrypted *tls.Conn and feeds every byte the server reads
// to a passive protocol parser. Reads on a conn are sequential, so parse needs
// no extra locking against itself.
type tapConn struct {
	net.Conn
	info  *ConnInfo
	parse func([]byte)
	cs    *connState
}

func (t *tapConn) Read(p []byte) (int, error) {
	n, err := t.Conn.Read(p)
	if n > 0 {
		t.parse(p[:n])
	}
	return n, err
}

// ConnectionState lets x/net/http2 populate Request.TLS and enforce the h2 TLS
// requirements even though the conn is wrapped.
func (t *tapConn) ConnectionState() tls.ConnectionState { return t.info.state }

func (t *tapConn) Close() error {
	err := t.Conn.Close()
	t.cs.release()
	return err
}
