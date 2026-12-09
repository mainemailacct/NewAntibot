package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

func selfSigned(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "load.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"load.test"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, p
}

func TestH3Load(t *testing.T) {
	cert, caPath := selfSigned(t)
	var redirTargetHits atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	mux.HandleFunc("/redir", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/target", http.StatusFound) })
	mux.HandleFunc("/target", func(w http.ResponseWriter, r *http.Request) { redirTargetHits.Add(1) })
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http3.Server{Handler: mux, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h3"}}}
	go func() { _ = srv.Serve(udp) }()
	t.Cleanup(func() { _ = srv.Close(); _ = udp.Close() })
	addr := "127.0.0.1:" + strconv.Itoa(udp.LocalAddr().(*net.UDPAddr).Port)
	before := runtime.NumGoroutine()

	// URL host is load.test (the SNI/verified name); -addr points at the real listener.
	res, err := run(context.Background(), config{URL: "https://load.test/ok", Conns: 2, Streams: 2, Duration: 700 * time.Millisecond,
		Warmup: 100 * time.Millisecond, CA: caPath, Addr: addr, Method: "GET"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Requests == 0 || len(res.Errors) != 0 || res.Status["200"] != res.Requests || res.ReqPerSec <= 0 {
		t.Fatalf("result %+v", res)
	}
	// Go's monotonic clock on Windows ticks in ~0.5-1 ms steps, so sub-millisecond loopback latencies can read 0.
	if res.LatencyMs.P50 < 0 || res.LatencyMs.P50 > res.LatencyMs.P99 || res.LatencyMs.P99 > res.LatencyMs.Max || res.LatencyMs.Max <= 0 {
		t.Fatalf("latency %+v", res.LatencyMs)
	}

	res, err = run(context.Background(), config{URL: "https://load.test/redir", Conns: 1, Streams: 1, Duration: 400 * time.Millisecond,
		CA: caPath, Addr: addr, Method: "GET"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Requests == 0 || res.Status["302"] != res.Requests || len(res.Status) != 1 || redirTargetHits.Load() != 0 {
		t.Fatalf("redirect result %+v target hits %d", res, redirTargetHits.Load())
	}

	// Wrong name against the trusted CA: every attempt is a dial/handshake error.
	res, err = run(context.Background(), config{URL: "https://other.test/ok", Conns: 1, Streams: 1, Duration: 300 * time.Millisecond,
		CA: caPath, Addr: addr, Method: "GET"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Requests != 0 || res.Errors[errDial] == 0 {
		t.Fatalf("bad-name result %+v", res)
	}

	// No goroutine leak after a clean shutdown. Close the test server first: its per-connection goroutines otherwise
	// live until the idle timeout and are not the client's (allow the rest to settle).
	_ = srv.Close()
	_ = udp.Close()
	var after int
	for i := 0; i < 50; i++ {
		after = runtime.NumGoroutine()
		if after <= before+4 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("goroutines %d -> %d", before, after)
}

func TestValidate(t *testing.T) {
	for _, c := range []config{
		{URL: "http://x/", Conns: 1, Streams: 1, Duration: time.Second, Insecure: true},
		{URL: "https://x/", Conns: 0, Streams: 1, Duration: time.Second, Insecure: true},
		{URL: "https://x/", Conns: 1, Streams: 1, Duration: time.Second},
	} {
		if _, err := validate(&c); err == nil {
			t.Fatalf("accepted %+v", c)
		}
	}
}
