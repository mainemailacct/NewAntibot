package l7botauth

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
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"antibot/decision/botauth"
	"antibot/decision/signal"
)

var now = time.Unix(1_800_000_000, 0)

type env struct {
	c    signal.Collector
	dir  *botauth.Directory
	priv ed25519.PrivateKey
	jwk  botauth.JWK
	mr   *miniredis.Miniredis
}

func setup(t *testing.T, trusted ...string) *env {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	jwk := botauth.JWK{Kty: "OKP", Crv: "Ed25519", X: base64.RawURLEncoding.EncodeToString(pub)}
	// In-process HTTPS directory server standing in for https://bot.example.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "max-age=600")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []botauth.JWK{jwk}})
	}))
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { rdb.Close() })
	dir := botauth.NewDirectory(rdb, botauth.DirectoryConfig{
		Client: &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}},
		URL:    func(string) string { return srv.URL + botauth.WellKnownPath },
	})
	return &env{c: New(dir, Config{Trusted: trusted, Now: func() time.Time { return now }}), dir: dir, priv: priv, jwk: jwk, mr: mr}
}

func (e *env) request(t *testing.T, p botauth.SignParams, agent string, tamper func(*signal.RequestContext)) *signal.RequestContext {
	t.Helper()
	rc := &signal.RequestContext{Method: "GET", Host: "site.test", Path: "/l/abc", Phase: signal.PhaseRequest,
		Headers: []signal.Header{{Name: "host", Value: "site.test"}, {Name: "user-agent", Value: "Bot/1"}}}
	if agent != "" {
		rc.Headers = append(rc.Headers, signal.Header{Name: "signature-agent", Value: agent})
	}
	if p.KeyID == "" {
		p.KeyID = e.jwk.Thumbprint()
	}
	m := &botauth.Message{Method: "GET", Authority: "site.test", Path: "/l/abc", Header: map[string][]string{}}
	if agent != "" {
		m.Header["signature-agent"] = []string{agent}
	}
	in, sg, err := botauth.Sign(m, p, e.priv)
	if err != nil {
		t.Fatal(err)
	}
	rc.Headers = append(rc.Headers, signal.Header{Name: "signature-input", Value: in}, signal.Header{Name: "signature", Value: sg})
	if tamper != nil {
		tamper(rc)
	}
	return rc
}

func params() botauth.SignParams {
	return botauth.SignParams{Components: []string{"@authority", "signature-agent"}, Created: now.Unix() - 5, Expires: now.Unix() + 300}
}

func collect(t *testing.T, e *env, rc *signal.RequestContext) []signal.Signal {
	t.Helper()
	s, err := e.c.Collect(context.Background(), rc)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

const agentHdr = `"https://bot.example"`

func TestMissThenVerified(t *testing.T) {
	e := setup(t, "bot.example")
	rc := e.request(t, params(), agentHdr, nil)
	if s := collect(t, e, rc); len(s) != 0 {
		t.Fatalf("cache miss must be evaluated unsigned: %v", s)
	}
	e.dir.Wait()
	s := collect(t, e, rc)
	if len(s) != 1 || s[0].ID != IDVerified || s[0].Veto != signal.VetoAllow || s[0].Category != signal.CatVerifiedAgent || s[0].Evidence["agent"] != "bot.example" {
		t.Fatalf("%+v", s)
	}
}

func TestDeclaredWhenNotTrusted(t *testing.T) {
	e := setup(t, "other.example")
	rc := e.request(t, params(), agentHdr, nil)
	collect(t, e, rc)
	e.dir.Wait()
	if s := collect(t, e, rc); len(s) != 1 || s[0].ID != IDDeclared || s[0].Veto != signal.VetoNone {
		t.Fatalf("%+v", s)
	}
}

func TestInvalidCases(t *testing.T) {
	e := setup(t, "bot.example")
	collect(t, e, e.request(t, params(), agentHdr, nil))
	e.dir.Wait()
	stale := params()
	stale.Created, stale.Expires = now.Unix()-1000, now.Unix()-500
	noAuth := params()
	noAuth.Components = []string{"@method", "signature-agent"}
	noAgentCover := params()
	noAgentCover.Components = []string{"@authority"}
	badKey := params()
	badKey.KeyID = "unknown-key"
	cases := map[string]*signal.RequestContext{
		"stale":           e.request(t, stale, agentHdr, nil),
		"no authority":    e.request(t, noAuth, agentHdr, nil),
		"agent uncovered": e.request(t, noAgentCover, agentHdr, nil),
		"unknown key":     e.request(t, badKey, agentHdr, nil),
		"no agent":        e.request(t, botauth.SignParams{Components: []string{"@authority"}, Created: now.Unix(), Expires: now.Unix() + 60}, "", nil),
		"tampered host":   e.request(t, params(), agentHdr, func(rc *signal.RequestContext) { rc.Host = "evil.test" }),
		"bad signature": e.request(t, params(), agentHdr, func(rc *signal.RequestContext) {
			for i := range rc.Headers {
				if rc.Headers[i].Name == "signature" {
					rc.Headers[i].Value = "sig1=:" + base64.StdEncoding.EncodeToString(make([]byte, 64)) + ":"
				}
			}
		}),
		"ip literal agent": e.request(t, params(), `"https://127.0.0.1"`, nil),
	}
	for name, rc := range cases {
		s := collect(t, e, rc)
		if len(s) != 1 || s[0].ID != IDInvalid || s[0].Veto != signal.VetoNone {
			t.Errorf("%s: %+v", name, s)
		}
	}
}

func TestIgnoredAndNeutral(t *testing.T) {
	e := setup(t, "bot.example")
	// No signature headers: nothing.
	if s := collect(t, e, &signal.RequestContext{Headers: []signal.Header{{Name: "user-agent", Value: "x"}}}); s != nil {
		t.Fatal(s)
	}
	// A different RFC 9421 use (no web-bot-auth tag): not ours.
	rc := &signal.RequestContext{Headers: []signal.Header{
		{Name: "signature-input", Value: `s1=("@method");created=1;keyid="k"`}, {Name: "signature", Value: "s1=:AAAA:"}}}
	if s := collect(t, e, rc); s != nil {
		t.Fatal(s)
	}
	// Garbage that claims web-bot-auth is invalid.
	rc = &signal.RequestContext{Headers: []signal.Header{
		{Name: "signature-input", Value: `s1=("@method"` + ";tag=\"web-bot-auth\""}, {Name: "signature", Value: "s1=:AAAA:"}}}
	if s := collect(t, e, rc); len(s) != 1 || s[0].ID != IDInvalid {
		t.Fatal(s)
	}
	// Unreachable directory: negative cache is neutral.
	e.mr.Set(botauth.KeyDir+"bot.example", `{"keys":null,"neg":true}`)
	if s := collect(t, e, e.request(t, params(), agentHdr, nil)); len(s) != 0 {
		t.Fatalf("negative cache must be neutral: %v", s)
	}
}

func TestFetchDisabled(t *testing.T) {
	e := setup(t, "bot.example")
	rdb := redis.NewClient(&redis.Options{Addr: e.mr.Addr()})
	t.Cleanup(func() { rdb.Close() })
	d := botauth.NewDirectory(rdb, botauth.DirectoryConfig{NoFetch: true})
	c := New(d, Config{Trusted: []string{"bot.example"}, Now: func() time.Time { return now }})
	rc := e.request(t, params(), agentHdr, nil)
	if s, _ := c.Collect(context.Background(), rc); len(s) != 0 {
		t.Fatal(s)
	}
	d.Wait()
	if e.mr.Exists(botauth.KeyDir + "bot.example") {
		t.Fatal("fetched although disabled")
	}
}

func TestRedisErrorIsCollectorError(t *testing.T) {
	e := setup(t, "bot.example")
	rc := e.request(t, params(), agentHdr, nil)
	e.mr.Close()
	if _, err := e.c.Collect(context.Background(), rc); err == nil {
		t.Fatal("expected collector error")
	}
}

func TestParseTrustedAndMeta(t *testing.T) {
	if got := ParseTrusted(" A.example, ,b.example"); len(got) != 2 || got[0] != "a.example" {
		t.Fatal(got)
	}
	e := setup(t)
	if signal.IsInline(e.c) || !signal.RunsIn(e.c, signal.PhaseRequest) || signal.RunsIn(e.c, signal.PhaseSensor) {
		t.Fatal("meta")
	}
}
