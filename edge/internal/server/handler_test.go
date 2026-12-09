package server

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"

	"antibot/decision/engine"
	"antibot/decision/signal"
	"antibot/edge/internal/config"
	"antibot/internal/contract"
)

func hdrNames(r http.Header) string {
	var ns []string
	for k := range r {
		if k == "Date" {
			continue
		}
		ns = append(ns, k)
	}
	sort.Strings(ns)
	return strings.Join(ns, ",")
}

func TestAllowRedirectAndCounters(t *testing.T) {
	e := newEnv(t, nil)
	e.putLink(baseLink("abc"))
	rec := e.get("/abc?utm=x&aff=999")
	if rec.Code != 302 {
		t.Fatalf("status %d", rec.Code)
	}
	// destination wins: aff=123 kept, utm added, aff=999 dropped
	if got := rec.Header().Get("Location"); got != "https://shop.example.com/p?aff=123&utm=x" {
		t.Fatalf("location %q", got)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("cache-control")
	}
	c := cookieOf(rec, "__ab_id")
	if c == nil || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.MaxAge != 365*24*3600 {
		t.Fatalf("device cookie %+v", c)
	}
	if !e.h.sig.validDeviceID(c.Value) {
		t.Fatal("device id not validly signed")
	}
	eventually(t, func() bool { v, _ := e.mr.Get(contract.ClicksKey("link-abc")); return v == "1" })
	ev := e.sink.last(t)
	if ev.Action != "ALLOW" || ev.Outcome != "destination" || ev.DestHost != "shop.example.com" || !ev.IsHuman || ev.Slug != "abc" || ev.Host != "_default" {
		t.Fatalf("event %+v", ev)
	}
	rc := e.eng.last()
	if rc.Attrs["device_id"] != c.Value || rc.Attrs["device_id_new"] != "1" || rc.LinkID != "link-abc" || rc.OrgID != "org-1" {
		t.Fatalf("attrs %+v", rc.Attrs)
	}
	// Returning visitor keeps the ID.
	rec2 := e.get("/abc", func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "__ab_id", Value: c.Value}) })
	if cookieOf(rec2, "__ab_id").Value != c.Value || e.eng.last().Attrs["device_id_new"] != "" {
		t.Fatal("device id not preserved")
	}
	// Forged ID is replaced.
	e.get("/abc", func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "__ab_id", Value: "AAAA.BBBB"}) })
	if e.eng.last().Attrs["device_id_new"] != "1" {
		t.Fatal("forged device id accepted")
	}
}

func TestAllowAndDeceiveLookIdentical(t *testing.T) {
	e := newEnv(t, nil)
	e.putLink(baseLink("abc"))
	a := e.get("/abc")
	e.eng.fn = decide(engine.ActionDeceive)
	d := e.get("/abc?aff=1")
	if a.Code != d.Code || hdrNames(a.Header()) != hdrNames(d.Header()) {
		t.Fatalf("differ: %d %q vs %d %q", a.Code, hdrNames(a.Header()), d.Code, hdrNames(d.Header()))
	}
	if d.Header().Get("Location") != "https://decoy.example/" {
		t.Fatalf("decoy location %q (incoming params must not be forwarded)", d.Header().Get("Location"))
	}
	if ev := e.sink.last(t); ev.Action != "DECEIVE" || ev.Outcome != "decoy" || ev.IsHuman {
		t.Fatalf("event %+v", ev)
	}
}

func TestWhitelistAction(t *testing.T) {
	e := newEnv(t, nil)
	e.putLink(baseLink("abc"))
	e.eng.fn = decide(engine.ActionWhitelist)
	rec := e.get("/abc")
	if rec.Code != 302 {
		t.Fatal(rec.Code)
	}
	ev := e.sink.last(t)
	if ev.Action != "WHITELIST" || !ev.Whitelisted || !ev.IsHuman {
		t.Fatalf("%+v", ev)
	}
}

func TestTargetingAndGeoFence(t *testing.T) {
	e := newEnv(t, nil)
	l := baseLink("t")
	l.Targeting = []contract.TargetingRule{
		{ID: "low", Priority: 1, Match: contract.TargetMatch{Countries: []string{"CH"}}, DestinationURL: "https://low.example/"},
		{ID: "hi", Priority: 10, Match: contract.TargetMatch{Countries: []string{"CH"}, Devices: []string{"mobile"}, OS: []string{"ios"}}, DestinationURL: "https://apps.example/ios"},
		{ID: "bad", Priority: 99, Match: contract.TargetMatch{}, DestinationURL: "javascript:alert(1)"},
	}
	l.GeoFence = &contract.GeoFence{Mode: "allow", Countries: []string{"CH", "FR"}}
	fb := "https://fallback.example/"
	l.FallbackURL = &fb
	e.putLink(l)
	setEnrich := func(country, dev, os string) {
		e.eng.fn = func(rc *signal.RequestContext, p engine.Policy) engine.Decision {
			rc.Enrich.Country, rc.Enrich.Device.Type, rc.Enrich.Device.OS = country, dev, os
			return engine.Decision{Action: engine.ActionAllow}
		}
	}
	setEnrich("CH", "mobile", "ios")
	if r := e.get("/t"); r.Header().Get("Location") != "https://apps.example/ios" || e.sink.last(t).Outcome != "targeted" {
		t.Fatalf("hi priority: %q", r.Header().Get("Location"))
	}
	setEnrich("CH", "desktop", "windows")
	if r := e.get("/t"); r.Header().Get("Location") != "https://low.example/" {
		t.Fatalf("low: %q", r.Header().Get("Location"))
	}
	setEnrich("FR", "desktop", "windows")
	if r := e.get("/t"); r.Header().Get("Location") != "https://shop.example.com/p?aff=123" {
		t.Fatalf("default: %q", r.Header().Get("Location"))
	}
	setEnrich("US", "desktop", "windows")
	r := e.get("/t")
	if r.Header().Get("Location") != fb {
		t.Fatalf("geofence fallback: %q", r.Header().Get("Location"))
	}
	if ev := e.sink.last(t); ev.Outcome != "geofenced" || ev.Action != "ALLOW" {
		t.Fatalf("%+v", ev)
	}
	l.FallbackURL = nil
	e.putLink(l)
	time.Sleep(5 * time.Millisecond)
	if r := e.get("/t"); r.Header().Get("Location") != "https://decoy.example/" {
		t.Fatalf("geofence decoy: %q", r.Header().Get("Location"))
	}
	// deny mode
	l.GeoFence = &contract.GeoFence{Mode: "deny", Countries: []string{"US"}}
	e.putLink(l)
	time.Sleep(5 * time.Millisecond)
	if e.get("/t").Header().Get("Location") != "https://decoy.example/" {
		t.Fatal("deny mode should fence US")
	}
}

func TestParamModes(t *testing.T) {
	dest, _ := url.Parse("https://shop.example.com/p?aff=123&x=1#frag")
	cases := []struct {
		mode, in string
		app      map[string]string
		want     string
	}{
		{"destination_wins", "aff=999&y=2", nil, "https://shop.example.com/p?aff=123&x=1&y=2#frag"},
		{"incoming_wins", "aff=999&y=2", nil, "https://shop.example.com/p?x=1&aff=999&y=2#frag"},
		{"drop_incoming", "aff=999&y=2", nil, "https://shop.example.com/p?aff=123&x=1#frag"},
		{"destination_wins", "utm_source=fb", map[string]string{"utm_source": "ab", "k": "v w"}, "https://shop.example.com/p?aff=123&x=1&utm_source=fb&k=v+w#frag"},
		{"drop_incoming", "", map[string]string{"utm_source": "ab", "aff": "evil"}, "https://shop.example.com/p?aff=123&x=1&utm_source=ab#frag"},
		{"", "a%20b=1", nil, "https://shop.example.com/p?aff=123&x=1&a%20b=1#frag"},
	}
	for i, c := range cases {
		if got := buildDestination(dest, c.in, c.mode, c.app); got != c.want {
			t.Errorf("case %d: got %q want %q", i, got, c.want)
		}
	}
}

func TestParseHTTPURLRejectsSchemes(t *testing.T) {
	for _, bad := range []string{"javascript:alert(1)", "data:text/html,x", "ftp://x.example/", "//x.example/", "/relative", "", "http://"} {
		if _, ok := parseHTTPURL(bad); ok {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, ok := parseHTTPURL("HTTPS://X.example/a"); !ok {
		t.Error("rejected valid")
	}
}

func TestUnavailableStates(t *testing.T) {
	e := newEnv(t, nil)
	past := e.now.Add(-time.Hour)
	capN := int64(2)
	fb := "https://fallback.example/x"

	l := baseLink("exp")
	l.ExpiresAt = &past
	e.putLink(l)
	l = baseLink("pau")
	l.Status = "paused"
	e.putLink(l)
	l = baseLink("cap")
	l.ClickCap = &capN
	e.putLink(l)
	e.mr.Set(contract.ClicksKey("link-cap"), "2")
	l = baseLink("dis")
	l.Status = "disabled_abuse"
	e.putLink(l)
	l = baseLink("pfb")
	l.Status = "paused"
	l.FallbackURL = &fb
	e.putLink(l)

	for slug, outcome := range map[string]string{"exp": "expired", "pau": "paused", "cap": "capped", "dis": "not_found", "nope": "not_found"} {
		before := len(e.eng.seen)
		r := e.get("/" + slug)
		if r.Code != 404 {
			t.Errorf("%s: status %d", slug, r.Code)
		}
		ev := e.sink.last(t)
		if ev.Outcome != outcome || ev.Action != "NONE" || ev.IsHuman {
			t.Errorf("%s: event %+v", slug, ev)
		}
		if len(e.eng.seen) != before {
			t.Errorf("%s: engine should not run", slug)
		}
	}
	r := e.get("/pfb")
	if r.Code != 302 || r.Header().Get("Location") != fb || e.sink.last(t).Outcome != "paused" {
		t.Fatalf("fallback: %d %q", r.Code, r.Header().Get("Location"))
	}
	// Reserved / malformed slugs are neutral 404s without Redis lookups.
	for _, p := range []string{"/", "/__ab/zzz", "/a/b", "/a.b", "/" + strings.Repeat("x", 65)} {
		if r := e.get(p); r.Code != 404 {
			t.Errorf("%s: %d", p, r.Code)
		}
	}
}

func TestCustomDomain(t *testing.T) {
	e := newEnv(t, nil)
	l := baseLink("cd")
	l.Host = "go.brand.com"
	e.putLink(l)
	req := func(host string) int {
		return e.get("/cd", func(r *http.Request) { r.Host = host }).Code
	}
	if req("go.brand.com") != 404 {
		t.Fatal("unverified domain must 404")
	}
	e.mr.Set(contract.DomainKey("go.brand.com"), `{"orgId":"org-1","verified":true,"defaultDecoyUrl":"https://domain-decoy.example/"}`)
	// Production sequence: API SETs the domain key, then publishes domain.upsert.
	// Without the event the 404 stays negatively cached for NegTTL (test: 1 ms,
	// which made this test flaky); the event purges it immediately.
	e.store.Invalidate(contract.ConfigEvent{Type: contract.EventDomainUpsert, Host: "go.brand.com"})
	if req("GO.Brand.com:8443") != 302 {
		t.Fatal("verified domain with port/case")
	}
	if ev := e.sink.last(t); ev.Host != "go.brand.com" {
		t.Fatalf("host %q", ev.Host)
	}
	e.eng.fn = decide(engine.ActionDeceive)
	r := e.get("/cd", func(r *http.Request) { r.Host = "go.brand.com" })
	if r.Header().Get("Location") != "https://domain-decoy.example/" {
		t.Fatalf("domain decoy %q", r.Header().Get("Location"))
	}
}

func TestDecoyResolutionChain(t *testing.T) {
	s := func(v string) *string { return &v }
	l := &contract.LinkConfig{}
	d := &contract.DomainConfig{}
	if got := resolveDecoy(l, d, "https://g.example/"); got != "https://g.example/" {
		t.Fatal(got)
	}
	l.OrgDefaultDecoyURL = s("https://org.example/")
	if got := resolveDecoy(l, d, "https://g.example/"); got != "https://org.example/" {
		t.Fatal(got)
	}
	d.DefaultDecoyURL = s("https://dom.example/")
	if got := resolveDecoy(l, d, "https://g.example/"); got != "https://dom.example/" {
		t.Fatal(got)
	}
	l.Protection.DecoyURL = s("https://link.example/")
	if got := resolveDecoy(l, d, "https://g.example/"); got != "https://link.example/" {
		t.Fatal(got)
	}
	l.Protection.DecoyURL = s("javascript:x") // unusable values are skipped
	if got := resolveDecoy(l, d, "https://g.example/"); got != "https://dom.example/" {
		t.Fatal(got)
	}
}

func TestPolicyMapping(t *testing.T) {
	e := newEnv(t, nil)
	l := baseLink("p")
	l.Protection = contract.Protection{Mode: "strict", ChallengeType: "pow", BotAction: "tarpit"}
	e.putLink(l)
	e.get("/p")
	p := e.eng.policy[0]
	if p.Mode != engine.ModeStrict || p.ChallengeType != engine.ChallengePoW || p.BotAction != engine.BotActionTarpit {
		t.Fatalf("%+v", p)
	}
}

func TestTarpitAndOverflow(t *testing.T) {
	// Generous MaxDuration: under load the drip must still emit the whole prefix
	// we assert on; the 1 ms interval keeps the held request short in practice.
	e := newEnv(t, func(c *config.Config, o *Options) {
		c.TarpitMax = 1
		o.Tarpit = TarpitOptions{Interval: time.Millisecond, MaxDuration: 700 * time.Millisecond}
	})
	l := baseLink("tp")
	l.Protection.BotAction = "tarpit"
	e.putLink(l)
	e.eng.fn = decide(engine.ActionBlock)

	done := make(chan *string, 1)
	go func() {
		r := e.get("/tp")
		b := body(r)
		_ = r
		done <- &b
	}()
	eventually(t, func() bool { return e.h.tarpitActive.Load() == 1 })
	// Overflow while the first is held: decoy.
	r := e.get("/tp")
	if r.Code != 302 || r.Header().Get("Location") != "https://decoy.example/" {
		t.Fatalf("overflow: %d %q", r.Code, r.Header().Get("Location"))
	}
	b := <-done
	if !strings.HasPrefix(*b, "<!doctype html>") {
		t.Fatalf("tarpit body %q", *b)
	}
	if e.h.tarpitActive.Load() != 0 {
		t.Fatal("tarpit counter leaked")
	}
	var tar bool
	for _, ev := range e.sink.all() {
		if ev.Outcome == "tarpit" && ev.Action == "BLOCK" {
			tar = true
		}
	}
	if !tar {
		t.Fatal("no tarpit event")
	}
}

func TestTarpitRespectsClientDisconnect(t *testing.T) {
	e := newEnv(t, func(c *config.Config, o *Options) { o.Tarpit.MaxDuration = 10 * time.Second })
	l := baseLink("tp")
	l.Protection.BotAction = "tarpit"
	e.putLink(l)
	e.eng.fn = decide(engine.ActionBlock)
	start := time.Now()
	r := e.get("/tp", func(r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Millisecond)
		t.Cleanup(cancel)
		*r = *r.WithContext(ctx)
	})
	if time.Since(start) > 2*time.Second || r.Code != 200 {
		t.Fatalf("tarpit did not stop on disconnect (%v)", time.Since(start))
	}
}

func TestBlockOptIn(t *testing.T) {
	e := newEnv(t, nil)
	l := baseLink("bl")
	l.Protection.BotAction = "block"
	e.putLink(l)
	e.eng.fn = decide(engine.ActionBlock)
	r := e.get("/bl")
	if r.Code != 403 || cookieOf(r, "__ab_id") == nil {
		t.Fatalf("%d", r.Code)
	}
	if ev := e.sink.last(t); ev.Action != "BLOCK" || ev.Outcome != "block" {
		t.Fatalf("%+v", ev)
	}
	// BLOCK with decoy policy (inconsistent engine) never 403s.
	l.Protection.BotAction = "decoy"
	e.putLink(l)
	time.Sleep(5 * time.Millisecond)
	if r := e.get("/bl"); r.Code != 302 {
		t.Fatalf("%d", r.Code)
	}
}

func TestFlagging(t *testing.T) {
	e := newEnv(t, nil)
	e.putLink(baseLink("f"))
	e.eng.fn = func(rc *signal.RequestContext, p engine.Policy) engine.Decision {
		rc.Enrich.ASNClass = "datacenter"
		return engine.Decision{Action: engine.ActionDeceive, Risk: 93.1, Category: signal.CatDatacenter}
	}
	e.get("/f")
	key := contract.FlaggedKey(e.eng.last().IPHash)
	eventually(t, func() bool { return e.mr.Exists(key) })
	if ttl := e.mr.TTL(key); ttl < 6*24*time.Hour || ttl > 7*24*time.Hour {
		t.Fatalf("ttl %v", ttl)
	}
	// below threshold: not flagged
	e.eng.fn = func(rc *signal.RequestContext, p engine.Policy) engine.Decision {
		return engine.Decision{Action: engine.ActionDeceive, Risk: 85}
	}
	e.get("/f", func(r *http.Request) { r.RemoteAddr = "198.51.100.99:1" })
	time.Sleep(50 * time.Millisecond)
	if len(e.mr.Keys()) > 0 {
		for _, k := range e.mr.Keys() {
			if strings.HasPrefix(k, "ab:ip:flagged:") && k != key {
				t.Fatal("flagged below threshold")
			}
		}
	}
}

func TestTestHeadersAndClientIP(t *testing.T) {
	// Outside dev: ignored (and stripped).
	e := newEnv(t, func(c *config.Config, o *Options) { c.Env = "prod"; c.DevTrustTestHeaders = true })
	e.putLink(baseLink("h"))
	e.get("/h", func(r *http.Request) {
		r.Header.Set("X-AB-Test-Client-IP", "203.0.113.5")
		r.Header.Set("X-AB-Test-Other", "1")
		r.Header.Set("X-Forwarded-For", "203.0.113.9")
	})
	rc := e.eng.last()
	if rc.ClientIP.String() != "198.51.100.7" {
		t.Fatalf("prod honored test header / XFF: %s", rc.ClientIP)
	}
	for _, h := range rc.Headers {
		if strings.HasPrefix(strings.ToLower(h.Name), "x-ab-test-") {
			t.Fatalf("test header leaked: %s", h.Name)
		}
	}
	// Dev with flag: honored; flag off: ignored.
	e2 := newEnv(t, func(c *config.Config, o *Options) { c.DevTrustTestHeaders = true })
	e2.putLink(baseLink("h"))
	e2.get("/h", func(r *http.Request) { r.Header.Set("X-AB-Test-Client-IP", "203.0.113.5") })
	if e2.eng.last().ClientIP.String() != "203.0.113.5" {
		t.Fatal("dev test header ignored")
	}
	for _, h := range e2.eng.last().Headers {
		if strings.HasPrefix(strings.ToLower(h.Name), "x-ab-test-") {
			t.Fatal("test header leaked in dev")
		}
	}
	e3 := newEnv(t, nil)
	e3.putLink(baseLink("h"))
	e3.get("/h", func(r *http.Request) { r.Header.Set("X-AB-Test-Client-IP", "203.0.113.5") })
	if e3.eng.last().ClientIP.String() != "198.51.100.7" {
		t.Fatal("dev without flag honored header")
	}
}

func TestTrustedProxyXFF(t *testing.T) {
	e := newEnv(t, func(c *config.Config, o *Options) {
		p1, _ := config.ParsePrefix("10.0.0.0/8")
		c.TrustedProxies = []netip.Prefix{p1}
	})
	e.putLink(baseLink("x"))
	e.get("/x", func(r *http.Request) {
		r.RemoteAddr = "10.1.1.1:5"
		r.Header.Set("X-Forwarded-For", "6.6.6.6, 203.0.113.50, 10.2.2.2")
	})
	if got := e.eng.last().ClientIP.String(); got != "203.0.113.50" {
		t.Fatalf("got %s", got)
	}
	// Untrusted peer: XFF ignored.
	e.get("/x", func(r *http.Request) { r.Header.Set("X-Forwarded-For", "6.6.6.6") })
	if got := e.eng.last().ClientIP.String(); got != "198.51.100.7" {
		t.Fatalf("got %s", got)
	}
}

func TestNoRawIPInLogs(t *testing.T) {
	e := newEnv(t, nil)
	e.putLink(baseLink("l"))
	e.get("/l", func(r *http.Request) { r.Header.Set("User-Agent", "Mozilla/5.0 SecretAgent/9.9") })
	e.get("/missing")
	e.mr.Close() // force Redis error logs
	e.get("/l2")
	out := e.logbuf.String()
	for _, bad := range []string{"198.51.100.7", "SecretAgent"} {
		if strings.Contains(out, bad) {
			t.Fatalf("log leaks %q: %s", bad, out)
		}
	}
}

func TestReservedRoutes(t *testing.T) {
	e := newEnv(t, nil)
	if r := e.get("/healthz"); r.Code != 200 {
		t.Fatal("healthz")
	}
	if r := e.get("/readyz"); r.Code != 200 || !strings.Contains(body(r), `"redis":true`) {
		t.Fatal("readyz")
	}
	if r := e.get("/robots.txt"); !strings.Contains(body(r), "Disallow: /") {
		t.Fatal("robots")
	}
	if r := e.get("/favicon.ico"); r.Code != 204 {
		t.Fatal("favicon")
	}
	e.mr.Close()
	if r := e.get("/readyz"); r.Code != 503 {
		t.Fatalf("readyz with redis down: %d", r.Code)
	}
	if r := e.get("/__ab/dev/decisions"); r.Code != 404 {
		t.Fatal("dev route must be off by default")
	}
}

func TestDevDebug(t *testing.T) {
	e := newEnv(t, func(c *config.Config, o *Options) { c.DevDebug = true })
	e.putLink(baseLink("d"))
	e.eng.fn = func(rc *signal.RequestContext, p engine.Policy) engine.Decision {
		return engine.Decision{Action: engine.ActionAllow, Risk: 12.5, Category: signal.CatNone,
			Contributions: []engine.Contribution{{SignalID: "l1.x", Points: 1.5, Detail: "why"}}}
	}
	r := e.get("/d")
	if !strings.Contains(r.Header().Get("X-AB-Debug"), "action=ALLOW; risk=12.5") {
		t.Fatalf("debug header %q", r.Header().Get("X-AB-Debug"))
	}
	e.get("/other")
	dr := e.get("/__ab/dev/decisions?slug=d&limit=5")
	if dr.Code != 200 || !strings.Contains(body(dr), `"slug":"d"`) || strings.Contains(body(dr), `"slug":"other"`) {
		t.Fatalf("%d %s", dr.Code, body(dr))
	}
	// prod ignores DevDebug
	e2 := newEnv(t, func(c *config.Config, o *Options) { c.Env = "prod"; c.DevDebug = true })
	e2.putLink(baseLink("d"))
	if e2.get("/d").Header().Get("X-AB-Debug") != "" {
		t.Fatal("debug header in prod")
	}
}

func TestRedisOutageServesFromCache(t *testing.T) {
	e := newEnv(t, func(c *config.Config, o *Options) {})
	// Use a store with a real TTL so entries are cached.
	e.store = config.NewStore(e.rdb, config.StoreOptions{RedisTimeout: 5 * time.Second, DefaultHosts: e.cfg.DefaultHosts, TTL: 50 * time.Millisecond, StaleGrace: time.Second})
	e.h.links = e.store
	e.putLink(baseLink("c"))
	if e.get("/c").Code != 302 {
		t.Fatal("warm")
	}
	e.mr.Close()
	time.Sleep(80 * time.Millisecond) // entry now stale
	if r := e.get("/c"); r.Code != 302 {
		t.Fatalf("stale serve: %d", r.Code)
	}
	if r := e.get("/never-seen"); r.Code != 404 {
		t.Fatalf("unknown during outage: %d", r.Code)
	}
}
