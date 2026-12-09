package acme

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

// Pebble end-to-end test (T-051). Gated by AB_ACME_PEBBLE=1 and run inside the Docker network created by
// testing/acme/run.sh, where Pebble (ACME CA) and pebble-challtestsrv (mock DNS) are reachable. It never
// talks to a public CA.
//
//	AB_ACME_PEBBLE_DIR      ACME directory URL        (https://pebble:14000/dir)
//	AB_ACME_PEBBLE_MGMT     Pebble management URL     (https://pebble:15000)
//	AB_ACME_PEBBLE_ROOT     PEM trusted for Pebble's own TLS (minica root)
//	AB_ACME_PEBBLE_CHALL    challtestsrv management   (http://challtestsrv:8055)
//	AB_ACME_PEBBLE_REDIS    shared Redis, DB 15       (redis://host.docker.internal:6379/15)
//	AB_ACME_PEBBLE_HTTP / _TLS  ports Pebble validates on (5002 / 5001)
func TestPebbleE2E(t *testing.T) {
	if os.Getenv("AB_ACME_PEBBLE") != "1" {
		t.Skip("set AB_ACME_PEBBLE=1 (testing/acme/run.sh) to run the Pebble end-to-end test")
	}
	env := func(k, def string) string {
		if v := os.Getenv(k); v != "" {
			return v
		}
		return def
	}
	dirURL := env("AB_ACME_PEBBLE_DIR", "https://pebble:14000/dir")
	mgmt := env("AB_ACME_PEBBLE_MGMT", "https://pebble:15000")
	rootPath := env("AB_ACME_PEBBLE_ROOT", "/t/pebble.minica.pem")
	chall := env("AB_ACME_PEBBLE_CHALL", "http://challtestsrv:8055")
	redisURL := env("AB_ACME_PEBBLE_REDIS", "redis://host.docker.internal:6379/15")
	httpPort, tlsPort := env("AB_ACME_PEBBLE_HTTP", "5002"), env("AB_ACME_PEBBLE_TLS", "5001")
	if !strings.HasSuffix(redisURL, "/15") {
		t.Fatalf("refusing to run against a Redis database other than 15: %s", redisURL)
	}
	if strings.Contains(dirURL, "letsencrypt.org") {
		t.Fatal("refusing to use a public CA")
	}

	ctx := context.Background()
	ropt, err := redis.ParseURL(redisURL)
	if err != nil {
		t.Fatal(err)
	}
	rdbA, rdbB := redis.NewClient(ropt), redis.NewClient(ropt)
	defer rdbA.Close()
	defer rdbB.Close()
	if err := rdbA.FlushDB(ctx).Err(); err != nil {
		t.Fatalf("redis: %v", err)
	}
	t.Cleanup(func() { _ = rdbA.FlushDB(context.Background()).Err() })

	myIP := localIPv4(t)
	minica, err := os.ReadFile(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	minicaPool := x509.NewCertPool()
	minicaPool.AppendCertsFromPEM(minica)
	apiClient := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: minicaPool}}}

	// Pebble's issuing root (for verifying issued leaf certificates).
	issuingRoots := x509.NewCertPool()
	{
		resp, err := apiClient.Get(mgmt + "/roots/0")
		if err != nil {
			t.Fatalf("pebble roots: %v", err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if !issuingRoots.AppendCertsFromPEM(b) {
			t.Fatal("pebble issuing root not parseable")
		}
	}

	// DNS (challtestsrv): e2e-one/e2e-unv resolve to this container; e2e-fail has no record, so validation fails.
	for _, h := range []string{"e2e-one.test", "e2e-unv.test"} {
		body, _ := json.Marshal(map[string]any{"host": h, "addresses": []string{myIP}})
		resp, err := http.Post(chall+"/add-a", "application/json", bytes.NewReader(body))
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("challtestsrv add-a %s: %v", h, err)
		}
		resp.Body.Close()
	}
	for h, verified := range map[string]bool{"e2e-one.test": true, "e2e-unv.test": false, "e2e-fail.test": true} {
		b, _ := json.Marshal(map[string]any{"orgId": "org-e2e", "verified": verified, "defaultDecoyUrl": nil})
		if err := rdbA.Set(ctx, "ab:domain:"+h, b, 0).Err(); err != nil {
			t.Fatal(err)
		}
	}

	static := staticCert(t, "localhost")
	key := testKey(t)
	type edge struct {
		name    string
		mgr     *Manager
		httpLn  net.Listener
		tlsLn   net.Listener
		mu      sync.Mutex
		results map[string]int
		hits    atomic.Int64
		chall   atomic.Int64
	}
	mkEdge := func(name string, rdb redis.UniversalClient, hp, tp string) *edge {
		e := &edge{name: name, results: map[string]int{}}
		var herr, terr error
		e.httpLn, herr = net.Listen("tcp", "0.0.0.0:"+hp)
		e.tlsLn, terr = net.Listen("tcp", "0.0.0.0:"+tp)
		if herr != nil || terr != nil {
			t.Fatalf("%s listen: %v %v", name, herr, terr)
		}
		_, hport, _ := net.SplitHostPort(e.httpLn.Addr().String())
		_, tport, _ := net.SplitHostPort(e.tlsLn.Addr().String())
		mgr, err := New(Options{
			Redis: rdb, Static: static, DefaultHosts: []string{"localhost"}, CA: dirURL, CARoot: rootPath,
			Email: "ops@example.invalid", Agreed: true, RatePerMin: 20, StorageKeys: [][]byte{key},
			HTTPPort: atoiOr(hport), HTTPSPort: atoiOr(tport), BackoffBase: 45 * time.Second,
			OnResult:   func(r string) { e.mu.Lock(); e.results[r]++; e.mu.Unlock() },
			OnCacheHit: func() { e.hits.Add(1) },
		})
		if err != nil {
			t.Fatal(err)
		}
		e.mgr = mgr
		app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
		counting := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
				e.chall.Add(1)
			}
			mgr.HTTPHandler(app).ServeHTTP(w, r)
		})
		srv := &http.Server{Handler: counting, ReadHeaderTimeout: 10 * time.Second}
		go srv.Serve(e.httpLn)
		t.Cleanup(func() { _ = srv.Close() })
		tc := &tls.Config{GetCertificate: mgr.GetCertificate, NextProtos: NextProtos, MinVersion: tls.VersionTLS12}
		go func() {
			for {
				c, err := e.tlsLn.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					tc := tls.Server(c, tc)
					_ = tc.HandshakeContext(context.Background())
				}()
			}
		}()
		t.Cleanup(func() { _ = e.tlsLn.Close(); mgr.Close() })
		return e
	}
	// A listens on the ports Pebble validates (5002 / 5001); B (the edge that receives the client) on ephemeral ones.
	edgeA := mkEdge("A", rdbA, httpPort, tlsPort)
	edgeB := mkEdge("B", rdbB, "0", "0")
	count := func(e *edge, r string) int { e.mu.Lock(); defer e.mu.Unlock(); return e.results[r] }

	dial := func(e *edge, sni string, verify bool) (*x509.Certificate, error) {
		d := &net.Dialer{Timeout: 3 * time.Minute}
		conn, err := d.Dial("tcp", e.tlsLn.Addr().String())
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		c := tls.Client(conn, &tls.Config{ServerName: sni, InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
		_ = conn.SetDeadline(time.Now().Add(3 * time.Minute))
		if err := c.Handshake(); err != nil {
			return nil, err
		}
		certs := c.ConnectionState().PeerCertificates
		leaf := certs[0]
		if verify {
			inter := x509.NewCertPool()
			for _, ic := range certs[1:] {
				inter.AddCert(ic)
			}
			if _, err := leaf.Verify(x509.VerifyOptions{DNSName: sni, Roots: issuingRoots, Intermediates: inter}); err != nil {
				return nil, fmt.Errorf("verify %s: %w", sni, err)
			}
		}
		return leaf, nil
	}

	// 1. unverified domain: refused locally, static certificate served, CA never contacted.
	leaf, err := dial(edgeB, "e2e-unv.test", false)
	if err != nil {
		t.Fatal(err)
	}
	if leaf.Subject.CommonName != "localhost" {
		t.Fatalf("unverified domain got %q instead of the static certificate", leaf.Subject.CommonName)
	}
	if count(edgeB, ResultRefused) != 1 || count(edgeB, ResultObtained) != 0 || count(edgeB, ResultFailed) != 0 {
		t.Fatalf("unverified results: %v", edgeB.results)
	}
	if n, _ := rdbA.Exists(ctx, StatusKey("e2e-unv.test")).Result(); n != 0 {
		t.Fatal("status written for an unverified domain")
	}

	// 2. verified domain: edge B issues through Pebble (challenge solved by edge A).
	start := time.Now()
	leafB, err := dial(edgeB, "e2e-one.test", true)
	if err != nil {
		t.Fatalf("issuance via edge B: %v", err)
	}
	t.Logf("issued e2e-one.test in %v, serial %s, notAfter %s", time.Since(start).Round(time.Millisecond), leafB.SerialNumber, leafB.NotAfter)
	if count(edgeB, ResultObtained)+count(edgeA, ResultObtained) != 1 {
		t.Fatalf("expected exactly one issuance, A=%v B=%v", edgeA.results, edgeB.results)
	}
	st := readStatus(t, rdbA, "e2e-one.test")
	if st.State != StateValid || st.NotAfter == nil || !st.NotAfter.Equal(leafB.NotAfter.UTC().Truncate(time.Second)) && st.NotAfter.Sub(leafB.NotAfter).Abs() > 2*time.Second {
		t.Fatalf("status after issuance: %+v (cert notAfter %s)", st, leafB.NotAfter)
	}

	// 3. edge A serves the same certificate from shared storage without issuing.
	hitsBefore := edgeA.hits.Load()
	leafA, err := dial(edgeA, "e2e-one.test", true)
	if err != nil {
		t.Fatalf("edge A: %v", err)
	}
	if leafA.SerialNumber.Cmp(leafB.SerialNumber) != 0 {
		t.Fatalf("edge A serial %s != edge B serial %s", leafA.SerialNumber, leafB.SerialNumber)
	}
	if count(edgeA, ResultObtained) != 0 || edgeA.hits.Load() != hitsBefore+1 {
		t.Fatalf("edge A must serve from storage (hits %d->%d, results %v)", hitsBefore, edgeA.hits.Load(), edgeA.results)
	}
	// and a repeat on B is a plain cache hit
	if _, err := dial(edgeB, "e2e-one.test", true); err != nil {
		t.Fatal(err)
	}
	if edgeB.hits.Load() < 1 || count(edgeB, ResultObtained)+count(edgeA, ResultObtained) != 1 {
		t.Fatalf("repeat handshake re-issued: A=%v B=%v hits=%d", edgeA.results, edgeB.results, edgeB.hits.Load())
	}
	// private keys are encrypted in Redis
	keys, _ := rdbA.Keys(ctx, "ab:acme:data:*.key").Result()
	if len(keys) == 0 {
		t.Fatal("no private key stored")
	}
	for _, k := range keys {
		v, _ := rdbA.HGet(ctx, k, "v").Bytes()
		if bytes.Contains(v, []byte("PRIVATE KEY")) {
			t.Fatalf("%s stored in plaintext", k)
		}
	}

	// 4. failing challenge (no DNS record): status failed, then backoff without contacting the CA again.
	leafF, err := dial(edgeB, "e2e-fail.test", false)
	if err != nil {
		t.Fatal(err)
	}
	if leafF.Subject.CommonName != "localhost" {
		t.Fatalf("failed issuance must fall back to the static certificate, got %q", leafF.Subject.CommonName)
	}
	fs := readStatus(t, rdbA, "e2e-fail.test")
	if fs.State != StateFailed || fs.LastError == nil || *fs.LastError == "" {
		t.Fatalf("status after failed issuance: %+v", fs)
	}
	if count(edgeB, ResultFailed) != 1 || edgeB.mgr.FailureCount("e2e-fail.test") != 1 {
		t.Fatalf("failure accounting: %v", edgeB.results)
	}
	t0 := time.Now()
	if _, err := dial(edgeB, "e2e-fail.test", false); err != nil {
		t.Fatal(err)
	}
	if time.Since(t0) > 5*time.Second || count(edgeB, ResultFailed) != 1 || count(edgeB, ResultRefused) < 2 {
		t.Fatalf("backoff must refuse locally and quickly: took %v, results %v", time.Since(t0), edgeB.results)
	}
	t.Logf("results A=%v B=%v hits A=%d B=%d challengeRequests A=%d", edgeA.results, edgeB.results, edgeA.hits.Load(), edgeB.hits.Load(), edgeA.chall.Load())

	// HTTP side: custom domains redirect to HTTPS, default hosts reach the app.
	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Timeout: 5 * time.Second}
	rq, _ := http.NewRequest("GET", "http://"+edgeB.httpLn.Addr().String()+"/x?y=1", nil)
	rq.Host = "e2e-one.test"
	resp, err := hc.Do(rq)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusPermanentRedirect || !strings.HasPrefix(resp.Header.Get("Location"), "https://e2e-one.test/x?y=1") {
		t.Fatalf("redirect: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func readStatus(t *testing.T, rdb redis.UniversalClient, host string) Status {
	t.Helper()
	raw, err := rdb.Get(context.Background(), StatusKey(host)).Bytes()
	if err != nil {
		t.Fatalf("status %s: %v", host, err)
	}
	var s Status
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

func atoiOr(s string) int {
	n := 0
	fmt.Sscanf(s, "%d", &n)
	return n
}

// localIPv4 returns the first non-loopback IPv4 address of this host (the container's address on the Docker network).
func localIPv4(t *testing.T) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok && !ipn.IP.IsLoopback() && ipn.IP.To4() != nil {
			return ipn.IP.String()
		}
	}
	t.Fatal("no non-loopback IPv4 address")
	return ""
}
