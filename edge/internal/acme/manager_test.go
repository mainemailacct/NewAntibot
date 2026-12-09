package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func staticCert(t *testing.T, names ...string) *tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: names[0]},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: names, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

type harness struct {
	m       *Manager
	mr      *miniredis.Miniredis
	rdb     *redis.Client
	static  *tls.Certificate
	mu      sync.Mutex
	results map[string]int
	now     time.Time
}

func newHarness(t *testing.T, rate int) *harness {
	t.Helper()
	h := &harness{results: map[string]int{}, now: time.Now()}
	h.mr = miniredis.RunT(t)
	h.rdb = redis.NewClient(&redis.Options{Addr: h.mr.Addr()})
	t.Cleanup(func() { _ = h.rdb.Close() })
	h.static = staticCert(t, "localhost", "*.platform.test")
	m, err := New(Options{
		Redis: h.rdb, Static: h.static, DefaultHosts: []string{"localhost", "127.0.0.1", "short.platform.test"},
		CA: "https://127.0.0.1:1/dir", Agreed: true, RatePerMin: rate, StorageKeys: [][]byte{testKey(t)},
		BackoffBase: time.Minute, BackoffMax: 8 * time.Minute, RedirectPort: "8443",
		OnResult: func(r string) { h.mu.Lock(); h.results[r]++; h.mu.Unlock() },
		Now:      func() time.Time { h.mu.Lock(); defer h.mu.Unlock(); return h.now },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	h.m = m
	return h
}

func (h *harness) advance(d time.Duration) { h.mu.Lock(); h.now = h.now.Add(d); h.mu.Unlock() }

func (h *harness) setDomain(host string, verified bool) {
	b, _ := json.Marshal(map[string]any{"orgId": "o1", "verified": verified, "defaultDecoyUrl": nil})
	h.mr.Set("ab:domain:"+host, string(b))
}

func TestDecisionRules(t *testing.T) {
	h := newHarness(t, 10)
	ctx := context.Background()
	h.setDomain("ok.example", true)
	h.setDomain("unv.example", false)

	var ref *refusal
	for name, want := range map[string]bool{
		"ok.example": true, "unv.example": false, "unknown.example": false,
		"127.0.0.1": false, "10.1.2.3": false, "::1": false,
		"localhost": false, "short.platform.test": false, "anything.platform.test": false, // covered by static wildcard
	} {
		err := h.m.decide(ctx, name)
		if want && err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if !want && !errors.As(err, &ref) {
			t.Errorf("%s: expected refusal, got %v", name, err)
		}
	}
}

func TestBackoffAndRateLimit(t *testing.T) {
	h := newHarness(t, 2)
	ctx := context.Background()
	h.setDomain("a.example", true)

	until := h.m.recordFailure("a.example")
	if got := until.Sub(h.now); got != time.Minute {
		t.Fatalf("first backoff %v", got)
	}
	var ref *refusal
	if err := h.m.decide(ctx, "a.example"); !errors.As(err, &ref) {
		t.Fatalf("host must be refused during backoff, got %v", err)
	}
	h.advance(61 * time.Second)
	if err := h.m.decide(ctx, "a.example"); err != nil {
		t.Fatalf("backoff elapsed: %v", err)
	}
	for i, want := range []time.Duration{2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 8 * time.Minute} {
		if got := h.m.recordFailure("a.example").Sub(h.now); got != want {
			t.Fatalf("backoff %d = %v, want %v", i+2, got, want)
		}
	}
	if h.m.FailureCount("a.example") != 5 {
		t.Fatal("failure count")
	}

	// rate limit: 2 per minute, refilled over time, renewals exempt
	if err := h.m.onEvent(ctx, "cert_obtaining", map[string]any{"identifier": "r1.example"}); err != nil {
		t.Fatal(err)
	}
	if err := h.m.onEvent(ctx, "cert_obtaining", map[string]any{"identifier": "r2.example"}); err != nil {
		t.Fatal(err)
	}
	if err := h.m.onEvent(ctx, "cert_obtaining", map[string]any{"identifier": "r3.example"}); err == nil {
		t.Fatal("third issuance in a minute must be rate limited")
	}
	if err := h.m.onEvent(ctx, "cert_obtaining", map[string]any{"identifier": "r1.example", "renewal": true}); err != nil {
		t.Fatalf("renewals are exempt: %v", err)
	}
	if h.results[ResultRateLimited] != 1 {
		t.Fatalf("results %v", h.results)
	}
	h.advance(31 * time.Second)
	if err := h.m.onEvent(ctx, "cert_obtaining", map[string]any{"identifier": "r3.example"}); err != nil {
		t.Fatalf("token refill: %v", err)
	}
}

func TestStatusRecordsFollowEvents(t *testing.T) {
	h := newHarness(t, 10)
	ctx := context.Background()
	read := func() Status {
		raw, err := h.rdb.Get(ctx, StatusKey("s.example")).Bytes()
		if err != nil {
			t.Fatal(err)
		}
		var s Status
		if err := json.Unmarshal(raw, &s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	_ = h.m.onEvent(ctx, "cert_obtaining", map[string]any{"identifier": "s.example"})
	if s := read(); s.State != StatePending || s.LastError != nil || s.NotAfter != nil {
		t.Fatalf("pending: %+v", s)
	}
	_ = h.m.onEvent(ctx, "cert_failed", map[string]any{"identifier": "s.example", "error": errors.New("validation failed: connection refused")})
	s := read()
	if s.State != StateFailed || s.LastError == nil || *s.LastError == "" || h.results[ResultFailed] != 1 {
		t.Fatalf("failed: %+v", s)
	}
	// obtained: notAfter is read from the stored certificate
	cert := staticCert(t, "s.example")
	pemBytes := pemCert(cert)
	_ = h.m.Storage().Store(ctx, "certificates/x/s.example/s.example.crt", pemBytes)
	_ = h.m.onEvent(ctx, "cert_obtained", map[string]any{"identifier": "s.example", "certificate_path": "certificates/x/s.example/s.example.crt"})
	s = read()
	if s.State != StateValid || s.NotAfter == nil || s.LastError != nil || h.results[ResultObtained] != 1 {
		t.Fatalf("valid: %+v", s)
	}
	if h.m.FailureCount("s.example") != 0 {
		t.Fatal("success must reset backoff")
	}
	// a failed renewal keeps notAfter (the old certificate still serves)
	_ = h.m.onEvent(ctx, "cert_failed", map[string]any{"identifier": "s.example", "renewal": true, "error": errors.New("boom")})
	if s = read(); s.State != StateFailed || s.NotAfter == nil {
		t.Fatalf("failed renewal: %+v", s)
	}
}

func TestSNISelection(t *testing.T) {
	h := newHarness(t, 10)
	hello := func(sni string, protos ...string) *tls.ClientHelloInfo {
		return &tls.ClientHelloInfo{ServerName: sni, SupportedProtos: protos}
	}
	for _, sni := range []string{"", "localhost", "LOCALHOST.", "127.0.0.1", "short.platform.test", "x.platform.test", "10.0.0.1"} {
		c, err := h.m.GetCertificate(hello(sni))
		if err != nil || c != h.static {
			t.Fatalf("SNI %q must get the static certificate: %v", sni, err)
		}
	}
	// an unverified domain is refused (static fallback) without any CA contact: CA points at a closed port
	h.setDomain("unv.example", false)
	c, err := h.m.GetCertificate(hello("unv.example", "h2"))
	if err != nil || c != h.static {
		t.Fatalf("unverified domain: %v", err)
	}
	if h.results[ResultRefused] != 1 {
		t.Fatalf("results %v", h.results)
	}
	// TLS-ALPN-01 validation handshakes (covered end to end by the Pebble test) never fall back to the static certificate
	if _, err := h.m.GetCertificate(hello("", "acme-tls/1")); err == nil {
		t.Fatal("alpn handshake without SNI must fail")
	}
}

func TestHTTPHandler(t *testing.T) {
	h := newHarness(t, 10)
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTeapot) })
	srv := h.m.HTTPHandler(next)
	do := func(host, path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "http://"+host+path, nil)
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		return w
	}
	if w := do("localhost:8088", "/abc"); w.Code != http.StatusTeapot {
		t.Fatalf("default host goes to the app: %d", w.Code)
	}
	if w := do("127.0.0.1:8088", "/abc"); w.Code != http.StatusTeapot {
		t.Fatalf("ip host goes to the app: %d", w.Code)
	}
	w := do("custom.example", "/abc?x=1")
	if w.Code != http.StatusPermanentRedirect || w.Header().Get("Location") != "https://custom.example:8443/abc?x=1" {
		t.Fatalf("custom domain redirects to https: %d %q", w.Code, w.Header().Get("Location"))
	}
	// a challenge for an unknown token is not answered (404 from the handler, no redirect, no panic)
	if w := do("custom.example", "/.well-known/acme-challenge/unknowntoken"); w.Code == http.StatusTeapot {
		t.Fatalf("challenge path must not reach the app: %d", w.Code)
	}
}

func pemCert(c *tls.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Certificate[0]})
}
