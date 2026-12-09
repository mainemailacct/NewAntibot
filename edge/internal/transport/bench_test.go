package transport

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// Benchmarks compare the capturing transport against a plain http.Server+TLS
// for a trivial handler: sequential request latency on one keep-alive
// connection ("Seq") and parallel throughput ("Par"), for HTTP/1.1 and HTTP/2.

var benchBody = []byte("ok")

func benchHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(benchBody) })
}

func startStdlib(b *testing.B) string {
	cert, _ := testCert(b)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	srv := &http.Server{
		Handler:   benchHandler(),
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"}},
	}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	b.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	return ln.Addr().String()
}

func benchClient(b *testing.B, addr string, h2 bool) *http.Client {
	_, pool := testCert(b)
	cfg := &tls.Config{RootCAs: pool, ServerName: "localhost"}
	var rt http.RoundTripper
	if h2 {
		cfg.NextProtos = []string{"h2"}
		rt = &http2.Transport{TLSClientConfig: cfg, DialTLSContext: func(ctx context.Context, network, _ string, c *tls.Config) (net.Conn, error) {
			return tls.Dial(network, addr, c)
		}}
	} else {
		cfg.NextProtos = []string{"http/1.1"}
		rt = &http.Transport{TLSClientConfig: cfg, MaxIdleConnsPerHost: 64, DialTLSContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return tls.Dial(network, addr, cfg)
		}}
	}
	b.Cleanup(func() {
		if c, ok := rt.(interface{ CloseIdleConnections() }); ok {
			c.CloseIdleConnections()
		}
	})
	return &http.Client{Transport: rt}
}

func doOne(b testing.TB, c *http.Client) {
	resp, err := c.Get("https://localhost/")
	if err != nil {
		b.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
}

func runBench(b *testing.B, addr string, h2 bool) {
	c := benchClient(b, addr, h2)
	doOne(b, c) // warm up the connection
	b.Run("Seq", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			doOne(b, c)
		}
	})
	b.Run("Par", func(b *testing.B) {
		b.ReportAllocs()
		b.SetParallelism(4)
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				doOne(b, c)
			}
		})
	})
}

func BenchmarkStdlibH1(b *testing.B) { runBench(b, startStdlib(b), false) }
func BenchmarkStdlibH2(b *testing.B) { runBench(b, startStdlib(b), true) }
func BenchmarkTransportH1(b *testing.B) {
	_, addr := startServer(b, benchHandler(), nil)
	runBench(b, addr, false)
}
func BenchmarkTransportH2(b *testing.B) {
	_, addr := startServer(b, benchHandler(), nil)
	runBench(b, addr, true)
}
