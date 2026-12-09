package botauth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

// RFC 9421 Appendix B.1.4 test-key-ed25519 and the B.2.6 example.
const (
	rfcPubX = "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs"
	rfcPrvD = "n4Ni-HpISpVObnQMW0wOhCKROaIKqKtW_2ZYb2p9KcU"

	rfcSigInput = `sig-b26=("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519"`
	rfcSig      = `sig-b26=:wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==:`
	rfcBase     = "\"date\": Tue, 20 Apr 2021 02:07:55 GMT\n\"@method\": POST\n\"@path\": /foo\n\"@authority\": example.com\n\"content-type\": application/json\n\"content-length\": 18\n\"@signature-params\": (\"date\" \"@method\" \"@path\" \"@authority\" \"content-type\" \"content-length\");created=1618884473;keyid=\"test-key-ed25519\""
)

func rfcMessage() *Message {
	return &Message{Method: "POST", Scheme: "https", Authority: "example.com", Path: "/foo", Query: "param=Value&Pet=dog",
		Header: map[string][]string{
			"date":           {"Tue, 20 Apr 2021 02:07:55 GMT"},
			"content-type":   {"application/json"},
			"content-length": {"18"},
		}}
}

func rfcKey(t *testing.T) ed25519.PublicKey {
	t.Helper()
	pub, err := JWK{Kty: "OKP", Crv: "Ed25519", X: rfcPubX}.Public()
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func TestRFC9421B26SignatureBase(t *testing.T) {
	sigs, err := ParseSignatures(rfcSigInput, rfcSig)
	if err != nil || len(sigs) != 1 {
		t.Fatal(sigs, err)
	}
	base, err := sigs[0].Base(rfcMessage())
	if err != nil {
		t.Fatal(err)
	}
	if string(base) != rfcBase {
		t.Fatalf("base mismatch:\n%s\nwant:\n%s", base, rfcBase)
	}
}

func TestRFC9421B26VerifyEd25519(t *testing.T) {
	sigs, _ := ParseSignatures(rfcSigInput, rfcSig)
	if err := sigs[0].Verify(rfcMessage(), rfcKey(t)); err != nil {
		t.Fatal(err)
	}
	// Any change to the message breaks it.
	m := rfcMessage()
	m.Path = "/bar"
	if err := sigs[0].Verify(m, rfcKey(t)); err == nil {
		t.Fatal("tampered path verified")
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := sigs[0].Verify(rfcMessage(), other); err == nil {
		t.Fatal("wrong key verified")
	}
}

func TestRFC9421PrivateKeyReproducesSignature(t *testing.T) {
	d, _ := base64.RawURLEncoding.DecodeString(rfcPrvD)
	priv := ed25519.NewKeyFromSeed(d)
	if got := base64.RawURLEncoding.EncodeToString(priv.Public().(ed25519.PublicKey)); got != rfcPubX {
		t.Fatalf("key mismatch %s", got)
	}
	// Ed25519 is deterministic: signing the RFC base yields the RFC signature.
	want, _ := ParseSignatures(rfcSigInput, rfcSig)
	got := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(rfcBase)))
	if got != base64.StdEncoding.EncodeToString(want[0].Value) {
		t.Fatal("signature differs from RFC vector")
	}
}

func TestParseErrors(t *testing.T) {
	bad := [][2]string{
		{"", rfcSig}, {rfcSigInput, ""},
		{`sig=("a";name="x")`, `sig=:AAAA:`},     // component parameters unsupported
		{`sig=("a"`, `sig=:AAAA:`},               // unterminated
		{`sig=("a");created=1`, `sig=:@@@:`},     // bad base64
		{`sig=("a");created=1`, `other=:AAAA:`},  // no matching signature
		{`sig=("a");created=1, ,`, `sig=:AAAA:`}, // junk
	}
	for _, c := range bad {
		if _, err := ParseSignatures(c[0], c[1]); err == nil {
			t.Errorf("accepted %q / %q", c[0], c[1])
		}
	}
	sigs, err := ParseSignatures(`a=("@authority");created=1;keyid="k";tag="web-bot-auth", b=("@method");created=2`, `a=:AAAA:, b=:AAAA:`)
	if err != nil || len(sigs) != 2 || sigs[0].Tag != Tag || sigs[1].Created != 2 {
		t.Fatal(sigs, err)
	}
}

func TestAgentHost(t *testing.T) {
	ok := map[string]string{
		`"https://Agent.Example"`:      "agent.example",
		`sig1="https://agent.example"`: "agent.example",
		`https://agent.example/x`:      "agent.example",
		`agent.example`:                "agent.example",
	}
	for in, want := range ok {
		if got, err := AgentHost(in); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, in := range []string{``, `"https://127.0.0.1"`, `"https://[::1]"`, `localhost`, `"https://a.example:8443"`, `"https://u@a.example"`, `"unterminated`, `a b.example`, `-x.example`} {
		if got, err := AgentHost(in); err == nil {
			t.Errorf("%q accepted as %q", in, got)
		}
	}
}

func TestCheckWebBotAuth(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	m := &Message{Header: map[string][]string{"signature-agent": {`"https://a.example"`}}}
	mk := func(created, expires int64, comps ...string) *Signature {
		return &Signature{Tag: Tag, KeyID: "k", Created: created, Expires: expires, Components: comps}
	}
	n := now.Unix()
	cases := []struct {
		name string
		s    *Signature
		ok   bool
	}{
		{"fine", mk(n-5, n+300, "@authority", "signature-agent"), true},
		{"no expires fresh", mk(n-30, 0, "@authority", "signature-agent"), true},
		{"no expires stale", mk(n-61, 0, "@authority", "signature-agent"), false},
		{"expired beyond skew", mk(n-600, n-61, "@authority", "signature-agent"), false},
		{"expired within skew", mk(n-600, n-59, "@authority", "signature-agent"), true},
		{"future beyond skew", mk(n+61, n+400, "@authority", "signature-agent"), false},
		{"future within skew", mk(n+59, n+400, "@authority", "signature-agent"), true},
		{"authority missing", mk(n, n+10, "@method", "signature-agent"), false},
		{"agent not covered", mk(n, n+10, "@authority"), false},
		{"no created", mk(0, n+10, "@authority", "signature-agent"), false},
		{"wrong tag", &Signature{Tag: "x", KeyID: "k", Created: n, Components: []string{"@authority", "signature-agent"}}, false},
	}
	for _, c := range cases {
		if err := c.s.CheckWebBotAuth(m, now); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// signature-agent not required when the request has no such header
	if err := mk(n, n+10, "@authority").CheckWebBotAuth(&Message{}, now); err != nil {
		t.Fatal(err)
	}
}

func TestSignRoundTripAndThumbprint(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	jwk := JWK{Kty: "OKP", Crv: "Ed25519", X: base64.RawURLEncoding.EncodeToString(pub)}
	m := &Message{Method: "GET", Authority: "Site.Example", Path: "/a", Header: map[string][]string{"signature-agent": {`"https://bot.example"`}}}
	in, sg, err := Sign(m, SignParams{Components: []string{"@authority", "signature-agent"}, Created: 100, Expires: 200, KeyID: jwk.Thumbprint()}, priv)
	if err != nil {
		t.Fatal(err)
	}
	sigs, err := ParseSignatures(in, sg)
	if err != nil {
		t.Fatal(err)
	}
	key, ok := FindKey([]JWK{jwk}, sigs[0].KeyID)
	if !ok || sigs[0].Verify(m, key) != nil {
		t.Fatal("round trip")
	}
	if _, ok := FindKey([]JWK{jwk}, "nope"); ok {
		t.Fatal("unknown keyid")
	}
	// RFC 8037 A.3 thumbprint of the RFC 9421 key is stable.
	if tp := (JWK{Kty: "OKP", Crv: "Ed25519", X: rfcPubX}).Thumbprint(); len(tp) != 43 {
		t.Fatal(tp)
	}
}

// directory server ------------------------------------------------------------

func newDirServer(t *testing.T, keys []JWK, cc string, hits *atomic.Int32) (*httptest.Server, *http.Client) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != WellKnownPath {
			http.NotFound(w, r)
			return
		}
		if cc != "" {
			w.Header().Set("Cache-Control", cc)
		}
		w.Header().Set("Content-Type", "application/http-message-signatures-directory+json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	}))
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return srv, &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
}

func TestDirectoryBackgroundFetchAndCache(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { rdb.Close() })
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	jwk := JWK{Kty: "OKP", Crv: "Ed25519", X: base64.RawURLEncoding.EncodeToString(pub)}
	var hits atomic.Int32
	srv, client := newDirServer(t, []JWK{jwk}, "max-age=60", &hits)
	d := NewDirectory(rdb, DirectoryConfig{Client: client, URL: func(h string) string {
		if h != "bot.example" {
			t.Errorf("host %s", h)
		}
		return srv.URL + WellKnownPath
	}})
	ctx := context.Background()
	if _, st, err := d.Lookup(ctx, "bot.example"); err != nil || st != Miss {
		t.Fatal(st, err)
	}
	d.Wait()
	keys, st, err := d.Lookup(ctx, "bot.example")
	if err != nil || st != Hit || len(keys) != 1 || keys[0].X != jwk.X {
		t.Fatal(keys, st, err)
	}
	// max-age=60 is clamped up to 5 minutes.
	if ttl := mr.TTL(KeyDir + "bot.example"); ttl != MinTTL {
		t.Fatalf("ttl %v", ttl)
	}
	d.Lookup(ctx, "bot.example")
	d.Wait()
	if hits.Load() != 1 {
		t.Fatalf("hits %d: cache not used", hits.Load())
	}
}

func TestDirectoryTTLClamp(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"max-age=86400000": MaxTTL, "max-age=3600, public": time.Hour, "no-store": DefaultTTL, "": DefaultTTL, "max-age=10": MinTTL,
	} {
		if got := clampTTL(maxAge(in)); got != want {
			t.Errorf("%q: %v want %v", in, got, want)
		}
	}
	// no-store maps to the default via 0; the clamp keeps it within [5m, 24h].
}

func TestDirectoryNeverBlocksAndNegativeCache(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { rdb.Close() })
	block := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-block }))
	t.Cleanup(func() { close(block); srv.Close() })
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	d := NewDirectory(rdb, DirectoryConfig{Client: client, Timeout: 200 * time.Millisecond, URL: func(string) string { return srv.URL + WellKnownPath }})
	start := time.Now()
	if _, st, _ := d.Lookup(context.Background(), "slow.example"); st != Miss || time.Since(start) > 190*time.Millisecond {
		t.Fatalf("lookup blocked: %v", time.Since(start))
	}
	d.Wait() // fetch times out after 200 ms
	if _, st, _ := d.Lookup(context.Background(), "slow.example"); st != Negative {
		t.Fatalf("state %v", st)
	}
	if ttl := mr.TTL(KeyDir + "slow.example"); ttl != NegativeTTL {
		t.Fatal(ttl)
	}
}

func TestDirectoryDisabledAndRedisError(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { rdb.Close() })
	var hits atomic.Int32
	srv, client := newDirServer(t, nil, "", &hits)
	d := NewDirectory(rdb, DirectoryConfig{NoFetch: true, Client: client, URL: func(string) string { return srv.URL + WellKnownPath }})
	if _, st, _ := d.Lookup(context.Background(), "x.example"); st != Miss {
		t.Fatal(st)
	}
	d.Wait()
	if hits.Load() != 0 {
		t.Fatal("fetched although disabled")
	}
	// A pre-seeded cache is still read.
	b, _ := json.Marshal(cached{Keys: []JWK{{Kty: "OKP", Crv: "Ed25519", X: "x"}}})
	mr.Set(KeyDir+"x.example", string(b))
	if k, st, _ := d.Lookup(context.Background(), "x.example"); st != Hit || len(k) != 1 {
		t.Fatal(st)
	}
	mr.Close()
	if _, _, err := d.Lookup(context.Background(), "x.example"); err == nil {
		t.Fatal("redis error must surface")
	}
}

func TestHardenedClientRefusesLoopback(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	t.Cleanup(srv.Close)
	c := hardenedClient(time.Second)
	if _, err := c.Get(srv.URL); err == nil || !strings.Contains(err.Error(), "non-public") {
		t.Fatalf("loopback must be refused, got %v", err)
	}
}

// T-055: the dial guard also refuses CGNAT, benchmarking, documentation and reserved ranges, and mapped IPv4 forms.
func TestNonPublicAddr(t *testing.T) {
	for _, a := range []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.100.100.200", "100.64.0.1",
		"198.18.0.5", "192.0.2.9", "203.0.113.1", "240.0.0.1", "0.1.2.3", "::1", "fd00:ec2::254", "fe80::1", "2001:db8::1", "64:ff9b::7f00:1"} {
		if !nonPublicAddr(netip.MustParseAddr(a).Unmap()) {
			t.Errorf("%s must be refused", a)
		}
	}
	for _, a := range []string{"8.8.8.8", "1.1.1.1", "100.128.0.1", "93.184.216.34", "2606:4700:4700::1111"} {
		if nonPublicAddr(netip.MustParseAddr(a)) {
			t.Errorf("%s must be allowed", a)
		}
	}
}
