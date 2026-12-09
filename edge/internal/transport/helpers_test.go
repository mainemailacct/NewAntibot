package transport

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"antibot/decision/signal"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

var (
	certOnce sync.Once
	certVal  tls.Certificate
	certPool *x509.CertPool
)

// testCert returns a self-signed ECDSA certificate valid for localhost.
func testCert(tb testing.TB) (tls.Certificate, *x509.CertPool) {
	tb.Helper()
	certOnce.Do(func() {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(err)
		}
		tpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: "localhost"},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(24 * time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true,
			IsCA:                  true,
			DNSNames:              []string{"localhost"},
			IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
		if err != nil {
			panic(err)
		}
		certVal = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
		leaf, _ := x509.ParseCertificate(der)
		certPool = x509.NewCertPool()
		certPool.AddCert(leaf)
	})
	return certVal, certPool
}

// seen is what a test handler observed for one request.
type seen struct {
	Method, Path, Proto, RemoteAddr string
	Headers                         []signal.Header
	H2                              *signal.H2Info
	CI                              *ConnInfo
	TLSNil                          bool
	Body                            []byte
}

type recorder struct {
	mu   sync.Mutex
	reqs []seen
	ch   chan seen
}

func newRecorder() *recorder { return &recorder{ch: make(chan seen, 256)} }

func (rc *recorder) handler(w http.ResponseWriter, r *http.Request) {
	s := seen{Method: r.Method, Path: r.RequestURI, Proto: r.Proto, RemoteAddr: r.RemoteAddr, TLSNil: r.TLS == nil}
	if ci, ok := FromContext(r.Context()); ok {
		s.CI = ci
		s.Headers, s.H2 = ci.RequestCapture(r)
	}
	if r.Body != nil {
		var b bytes.Buffer
		_, _ = b.ReadFrom(r.Body)
		s.Body = b.Bytes()
	}
	rc.mu.Lock()
	rc.reqs = append(rc.reqs, s)
	rc.mu.Unlock()
	rc.ch <- s
	_, _ = w.Write([]byte("ok"))
}

func (rc *recorder) next(t *testing.T) seen {
	t.Helper()
	select {
	case s := <-rc.ch:
		return s
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for handler")
		return seen{}
	}
}

// startServer starts a transport Server on 127.0.0.1:0 and registers cleanup.
func startServer(t testing.TB, h http.Handler, mod func(*ServerConfig)) (*Server, string) {
	t.Helper()
	cert, _ := testCert(t)
	cfg := ServerConfig{
		Handler:   h,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"}},
	}
	if mod != nil {
		mod(&cfg)
	}
	srv := NewServer(cfg)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		select {
		case err := <-errc:
			if err != ErrServerClosed {
				t.Errorf("Serve returned %v, want ErrServerClosed", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("Serve did not return after Shutdown")
		}
	})
	return srv, ln.Addr().String()
}

func clientTLS(alpn ...string) *tls.Config {
	_, pool := certPoolOnly()
	return &tls.Config{RootCAs: pool, ServerName: "localhost", NextProtos: alpn}
}

func certPoolOnly() (tls.Certificate, *x509.CertPool) { return certVal, certPool }

// recConn records everything written through it.
type recConn struct {
	net.Conn
	mu  sync.Mutex
	buf bytes.Buffer
}

func (r *recConn) Write(p []byte) (int, error) {
	r.mu.Lock()
	r.buf.Write(p)
	r.mu.Unlock()
	return r.Conn.Write(p)
}

func (r *recConn) written() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]byte(nil), r.buf.Bytes()...)
}

// helloFromWire extracts the reassembled ClientHello handshake message from the
// first TLS records of a client byte stream.
func helloFromWire(t testing.TB, wire []byte) []byte {
	t.Helper()
	var hs []byte
	for len(wire) >= 5 && wire[0] == 22 {
		n := int(binary.BigEndian.Uint16(wire[3:5]))
		if len(wire) < 5+n {
			break
		}
		hs = append(hs, wire[5:5+n]...)
		wire = wire[5+n:]
		if len(hs) >= 4 {
			total := 4 + (int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3]))
			if len(hs) >= total {
				return hs[:total]
			}
		}
	}
	t.Fatal("could not extract ClientHello from wire bytes")
	return nil
}

// dialTLS dials addr over TCP, records the client's bytes and handshakes.
func dialTLS(t testing.TB, addr string, cfg *tls.Config) (*tls.Conn, *recConn) {
	t.Helper()
	raw, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	rc := &recConn{Conn: raw}
	tc := tls.Client(rc, cfg)
	_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tc.Handshake(); err != nil {
		_ = raw.Close()
		t.Fatalf("client handshake: %v", err)
	}
	_ = tc.SetDeadline(time.Time{})
	t.Cleanup(func() { _ = tc.Close() })
	return tc, rc
}

func names(h []signal.Header) []string {
	out := make([]string, len(h))
	for i := range h {
		out[i] = h[i].Name
	}
	return out
}

func hd(name, value string) signal.Header { return signal.Header{Name: name, Value: value} }
