package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"

	"antibot/decision/engine"
	"antibot/decision/signal"
	"antibot/edge/internal/config"
	"antibot/edge/internal/transport"
	"antibot/edge/internal/wire"
)

func testCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

const chromeUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"

// TestHTTP3EndToEnd serves HTTP/3 and TCP HTTPS from one edge handler (real engine, real collectors):
// an h3 request through the quic-go client is decided with transport h3, the captured ja4q/qtp and the
// l1.quic.library signal; a TCP request advertises HTTP/3 with Alt-Svc and counts as h2.
func TestHTTP3EndToEnd(t *testing.T) {
	var m *Metrics
	e := newEnv(t, func(c *config.Config, o *Options) {
		m = NewMetrics()
		o.Metrics = m
		o.ConnLookup = func(ctx context.Context) (ConnSource, bool) {
			if ci, ok := transport.FromContext(ctx); ok {
				return ci, true
			}
			return h3ConnFromContext(ctx)
		}
	})
	wired, err := wire.Build(context.Background(), wire.Deps{Redis: e.rdb, DataDir: t.TempDir(), Refresh: -1, BotAuthNoFetch: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(wired.Close)
	eng, err := engine.NewWithOptions(engine.Config{CollectorTimeout: time.Second, SensorCollectorTimeout: time.Second},
		wired.Enricher, []engine.Option{engine.WithObserver(m)}, wired.Collectors...)
	if err != nil {
		t.Fatal(err)
	}
	e.eng.fn = func(rc *signal.RequestContext, p engine.Policy) engine.Decision {
		return eng.Decide(context.Background(), rc, p)
	}
	e.putLink(baseLink("h3"))

	tlsConf := &tls.Config{Certificates: []tls.Certificate{testCert(t)}, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcpPort := ln.Addr().(*net.TCPAddr).Port
	tsrv := transport.NewServer(transport.ServerConfig{Handler: withAltSvc(e.h, 8443), Logger: log, TLSConfig: tlsConf})
	go func() { _ = tsrv.Serve(ln) }()
	errc := make(chan error, 1)
	h3s, err := StartHTTP3("127.0.0.1:0", tlsConf, e.h, log, errc, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = h3s.Shutdown(ctx)
		_ = tsrv.Shutdown(ctx)
	})
	udpPort := h3s.Addr().(*net.UDPAddr).Port

	// HTTP/3.
	h3c := &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	t.Cleanup(func() { _ = h3c.Close() })
	req, _ := http.NewRequest(http.MethodGet, "https://localhost:"+strconv.Itoa(udpPort)+"/h3", nil)
	req.Header.Set("User-Agent", chromeUA)
	resp, err := h3c.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.ProtoMajor != 3 {
		t.Fatalf("proto %s", resp.Proto)
	}
	rc := e.eng.last()
	if rc == nil {
		t.Fatal("no decision for the h3 request")
	}
	if rc.Transport != "h3" || rc.Attrs["transport"] != "h3" || rc.Proto != "HTTP/3.0" {
		t.Fatalf("transport %q attrs %q proto %q", rc.Transport, rc.Attrs["transport"], rc.Proto)
	}
	if !strings.HasPrefix(rc.Attrs["ja4q"], "q13d") || !strings.Contains(rc.Attrs["ja4q"], "h3") || rc.Attrs["qtp"] == "" {
		t.Fatalf("ja4q/qtp attrs: %q %q", rc.Attrs["ja4q"], rc.Attrs["qtp"])
	}
	if rc.TLS == nil || rc.TLS.NegotiatedALPN != "h3" || len(rc.TLS.RawClientHello) != 0 {
		t.Fatalf("tls info %+v", rc.TLS)
	}
	ev := e.sink.last(t)
	ids := map[string]bool{}
	for _, s := range ev.Signals {
		ids[s.ID] = true
	}
	if !ids["l1.quic.library"] {
		t.Fatalf("l1.quic.library missing from %v", ids)
	}
	if ids["l1.tls.plaintext"] || ids["l2.headers.order_mismatch"] {
		t.Fatalf("h3 judged as plaintext / by header order: %v", ids)
	}

	// TCP: Alt-Svc advertises h3, the request counts as h2 (Go's client negotiates it).
	tc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	t.Cleanup(tc.CloseIdleConnections)
	treq, _ := http.NewRequest(http.MethodGet, "https://localhost:"+strconv.Itoa(tcpPort)+"/h3", nil)
	treq.Header.Set("User-Agent", chromeUA)
	tr, err := tc.Do(treq)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, tr.Body)
	tr.Body.Close()
	if got := tr.Header.Get("Alt-Svc"); got != `h3=":8443"; ma=86400` {
		t.Fatalf("Alt-Svc = %q", got)
	}
	trc := e.eng.last()
	if trc.Transport != "h2" || trc.Attrs["transport"] != "h2" || trc.Attrs["ja4q"] != "" {
		t.Fatalf("tcp transport %q attrs %v", trc.Transport, trc.Attrs)
	}
	for _, s := range e.sink.last(t).Signals {
		if strings.HasPrefix(s.ID, "l1.quic.") {
			t.Fatalf("QUIC signal %s on a TCP request", s.ID)
		}
	}

	// Metrics carry the transport label.
	got := map[string]float64{}
	mfs, _ := m.Reg.Gather()
	for _, mf := range mfs {
		if mf.GetName() != "ab_edge_requests_total" {
			continue
		}
		for _, mm := range mf.GetMetric() {
			for _, l := range mm.GetLabel() {
				if l.GetName() == "transport" {
					got[l.GetValue()] += mm.GetCounter().GetValue()
				}
			}
		}
	}
	if got["h3"] != 1 || got["h2"] != 1 {
		t.Fatalf("requests by transport: %v", got)
	}
	select {
	case err := <-errc:
		t.Fatalf("http3 serve error: %v", err)
	default:
	}
}

func TestAltPortFor(t *testing.T) {
	for _, c := range []struct {
		cfg  config.HTTP3Config
		addr string
		want int
	}{
		{config.HTTP3Config{}, ":8443", 8443},
		{config.HTTP3Config{}, "[::]:9443", 9443},
		{config.HTTP3Config{AltPort: 443}, ":8443", 443},
		{config.HTTP3Config{}, "garbage", 443},
	} {
		if got := altPortFor(c.cfg, c.addr); got != c.want {
			t.Errorf("altPortFor(%+v, %q) = %d, want %d", c.cfg, c.addr, got, c.want)
		}
	}
}

func TestTransportOf(t *testing.T) {
	for in, want := range map[string]string{"HTTP/1.1": "h1", "HTTP/1.0": "h1", "HTTP/2.0": "h2", "HTTP/3.0": "h3", "": "h1"} {
		if got := transportOf(in); got != want {
			t.Errorf("transportOf(%q) = %q, want %q", in, got, want)
		}
	}
}
