//go:build ignore

// capturetool listens with TLS on an ephemeral port on all interfaces,
// dumps the raw ClientHello (handshake message, reassembled across records)
// of every connection to <outdir>/<label>.bin (first hello per label), and
// answers with a tiny HTTP/1.1 response.
//
// Usage: go run ./internal/capturetool -out testdata/captures [-port 0] [-seq]
// Clients must connect to https://localhost:<port>/<label> (label = path).
// SNI is whatever the client sends; certificate is self-signed (clients must
// skip verification, e.g. curl -k).
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// recordingConn records the first bytes the client sends.
type recordingConn struct {
	net.Conn
	mu  sync.Mutex
	buf []byte
	max int
}

func (c *recordingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	if len(c.buf) < c.max {
		c.buf = append(c.buf, p[:n]...)
	}
	c.mu.Unlock()
	return n, err
}

// helloFrom reassembles the first handshake message from TLS records.
func helloFrom(b []byte) []byte {
	var hs []byte
	for len(b) >= 5 && b[0] == 0x16 {
		l := int(binary.BigEndian.Uint16(b[3:5]))
		if 5+l > len(b) {
			l = len(b) - 5
		}
		hs = append(hs, b[5:5+l]...)
		b = b[5+l:]
		if len(hs) >= 4 && len(hs) >= 4+int(hs[1])<<16+int(hs[2])<<8+int(hs[3]) {
			break
		}
	}
	if len(hs) >= 4 {
		n := 4 + int(hs[1])<<16 + int(hs[2])<<8 + int(hs[3])
		if n <= len(hs) {
			hs = hs[:n]
		}
	}
	return hs
}

type listener struct {
	net.Listener
	out   string
	conns sync.Map // remote addr -> *recordingConn
}

func (l *listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	rc := &recordingConn{Conn: c, max: 64 << 10}
	l.conns.Store(c.RemoteAddr().String(), rc)
	return rc, nil
}

func main() {
	out := flag.String("out", "testdata/captures", "output directory")
	port := flag.Int("port", 0, "port (0 = ephemeral)")
	flag.Parse()
	_ = os.MkdirAll(*out, 0o755)

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}

	ln, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", *port))
	if err != nil {
		panic(err)
	}
	l := &listener{Listener: ln, out: *out}
	fmt.Println("listening on", ln.Addr())
	srv := &http.Server{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"}},
		ConnState: func(c net.Conn, s http.ConnState) {},
	}
	var saved sync.Map
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		label := strings.Trim(r.URL.Path, "/")
		label = strings.Map(func(c rune) rune {
			if c == '/' || c == 0x5c || c == ':' {
				return '_'
			}
			return c
		}, label)
		if label != "" {
			if _, dup := saved.LoadOrStore(label, true); !dup {
				// find the recorded bytes for this connection
				if v, ok := l.conns.Load(r.RemoteAddr); ok {
					rc := v.(*recordingConn)
					rc.mu.Lock()
					h := helloFrom(rc.buf)
					rc.mu.Unlock()
					_ = os.WriteFile(filepath.Join(*out, label+".bin"), h, 0o644)
					fmt.Printf("saved %s (%d bytes) UA=%q\n", label, len(h), r.UserAgent())
				}
			}
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "ok\n")
	})
	if err := srv.ServeTLS(l, "", ""); err != nil {
		panic(err)
	}
}
