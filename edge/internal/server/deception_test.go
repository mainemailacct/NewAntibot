package server

import (
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/redis/go-redis/v9"

	"antibot/decision/engine"
	"antibot/decision/signal"
	"antibot/decision/signals/l3browser"
	"antibot/decision/signals/l8trap"
	"antibot/edge/internal/config"
	"antibot/internal/contract"
)

// trapEnv is a chalEnv whose engine is the real one with the real l8trap collector (plus l3browser for the
// escalation tests) and a stub request-phase collector that plays the enricher from the user agent:
// "dc" -> datacenter, "mobile" -> mobile, "priv" -> private address.
type trapEnv struct {
	*chalEnv
	conv *convSink
}

type convSink struct {
	mu  sync.Mutex
	evs []*contract.ConversionEvent
}

func (c *convSink) PublishConversion(ev *contract.ConversionEvent) bool {
	c.mu.Lock()
	c.evs = append(c.evs, ev)
	c.mu.Unlock()
	return true
}
func (c *convSink) all() []*contract.ConversionEvent {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]*contract.ConversionEvent(nil), c.evs...)
}

// convEvents wraps the plain sink so the handler sees a ConversionSink.
type convEvents struct {
	*sink
	*convSink
}

// uaEnricher plays the enricher before any collector runs (no concurrent writes to rc.Enrich).
type uaEnricher struct{}

func (uaEnricher) Enrich(_ context.Context, rc *signal.RequestContext) error {
	rc.Enrich.Device.Browser = "Chrome"
	switch ua := rc.UserAgent; {
	case strings.Contains(ua, "dc"):
		rc.Enrich.ASNClass = signal.ASNClass("datacenter")
	case strings.Contains(ua, "mobile"):
		rc.Enrich.ASNClass = signal.ASNClass("mobile")
	case strings.Contains(ua, "priv"):
		rc.Enrich.IsPrivate = true
	}
	return nil
}

func trapEngine(t *testing.T, rdb redis.UniversalClient, wl engine.WhitelistChecker, extra ...signal.Collector) engine.Engine {
	t.Helper()
	cols := append([]signal.Collector{l8trap.New(rdb)}, extra...)
	eng, err := engine.New(engine.Config{CollectorTimeout: 2e9, SensorCollectorTimeout: 2e9, Whitelist: wl}, uaEnricher{}, cols...)
	if err != nil {
		t.Fatal(err)
	}
	return eng
}

func newTrapEnv(t *testing.T, mut func(*config.Config, *Options), extra ...signal.Collector) *trapEnv {
	t.Helper()
	conv := &convSink{}
	var wl engine.WhitelistChecker
	te := &trapEnv{conv: conv}
	ce := newChalEnv(t, func(c *config.Config, o *Options) {
		c.DecoyGenerated = true
		if mut != nil {
			mut(c, o)
		}
		wl = o.Whitelist
	})
	// Wrap the sink after construction so the handler publishes conversions to conv.
	ce.h.events = &convEvents{sink: ce.sink, convSink: conv}
	ce.h.conv = conv
	te.chalEnv = ce
	ce.useReal(trapEngine(t, ce.rdb, wl, extra...))
	return te
}

func (e *trapEnv) userAgent(ua string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("User-Agent", ua) }
}

func withCookie(c *http.Cookie) func(*http.Request) {
	return func(r *http.Request) {
		if c != nil {
			r.AddCookie(c)
		}
	}
}

var hpRe = regexp.MustCompile(`href="/__ab/hp/([A-Za-z0-9_.-]+)"`)

func hpTokens(body string) []string {
	var out []string
	for _, m := range hpRe.FindAllStringSubmatch(body, -1) {
		out = append(out, m[1])
	}
	return out
}

func (e *trapEnv) sensorEvent(rid string) *contract.DecisionEvent {
	for _, ev := range e.sink.all() {
		if ev.RequestID == rid && ev.Outcome == "sensor" {
			return ev
		}
	}
	return nil
}

// ---------------------------------------------------------------------------------------------------------------

func TestHoneypotAnchorsOnEveryPage(t *testing.T) {
	e := newTrapEnv(t, nil)
	e.putLink(baseLink("a"))
	pg := e.loadPage(t, "/a")
	toks := hpTokens(pg.body)
	if len(toks) == 0 {
		t.Fatalf("no honeypot anchor on the sensor page: %s", pg.body)
	}
	for _, want := range []string{`rel="nofollow"`, `tabindex="-1"`, `aria-hidden="true"`, ` hidden`} {
		if !strings.Contains(pg.body, want) {
			t.Fatalf("sensor page anchor lacks %s", want)
		}
	}
	if strings.Contains(pg.body, "style=") {
		t.Fatal("inline style would violate the sensor CSP")
	}
	// The token verifies with the contract verifier and names the sensor page's request.
	tok, err := contract.VerifyHoneypotToken(e.cfg.TokenKey, toks[0])
	if err != nil || tok.IPH == "" || tok.RID == "" {
		t.Fatalf("token %v %+v", err, tok)
	}
	if ev := e.sensorEvent(tok.RID); ev == nil {
		t.Fatal("token request id does not match the sensor page event")
	}

	// PoW page (reload route) and puzzle page carry anchors with the nonce'd classes and no inline styles.
	e.powLink("p", "pow")
	e.script(engine.ActionAllow, engine.ActionChallenge, nil)
	_, pp := e.toPow(t, "p", samplePayload(t))
	if len(hpTokens(pp.body)) != 2 || !strings.Contains(pp.body, `class="ab-h1"`) || !strings.Contains(pp.body, `class="ab-h2"`) {
		t.Fatalf("pow page anchors: %v", hpTokens(pp.body))
	}
	if strings.Contains(strings.ReplaceAll(pp.body, "<style nonce=", ""), "style=") {
		t.Fatal("pow page has an inline style attribute")
	}
	csp := pp.rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "style-src 'nonce-") {
		t.Fatalf("csp %s", csp)
	}
	// M1 interstitial (sensor off).
	l := baseLink("m1")
	l.Protection.Sensor = "off"
	e.putLink(l)
	e.eng.fn = func(rc *signal.RequestContext, p engine.Policy) engine.Decision {
		return engine.Decision{RequestID: rc.RequestID, Action: engine.ActionChallenge, ChallengeType: engine.ChallengeInvisible, Risk: 50, BotAction: p.BotAction}
	}
	rec := e.get("/m1")
	if rec.Code != 200 || len(hpTokens(body(rec))) == 0 {
		t.Fatalf("interstitial %d: %s", rec.Code, body(rec))
	}
}

func TestHoneypotHitThenVetoed(t *testing.T) {
	e := newTrapEnv(t, nil)
	e.putLink(baseLink("a"))
	pg := e.loadPage(t, "/a", e.userAgent("resident"))
	tok := hpTokens(pg.body)[0]
	rid, _ := contract.VerifyHoneypotToken(e.cfg.TokenKey, tok)
	dev := pg.dev

	// A request before the hit is not vetoed.
	if rec := e.get("/a", withCookie(dev), e.userAgent("resident")); rec.Code != 200 {
		t.Fatalf("pre-hit %d", rec.Code)
	}
	// The hit: plain 200 (no tell), same body whatever the token.
	rec := e.get(contract.HoneypotPrefix+tok, withCookie(dev), e.userAgent("resident"))
	bad := e.get(contract.HoneypotPrefix+"garbage.token", withCookie(dev))
	if rec.Code != 200 || bad.Code != 200 || body(rec) != body(bad) || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("hp answers differ: %d %d", rec.Code, bad.Code)
	}
	var hp *contract.DecisionEvent
	for _, ev := range e.sink.all() {
		if ev.EventType == contract.EventTypeHoneypot {
			hp = ev
		}
	}
	if hp == nil || hp.RequestID != rid.RID || hp.LinkID != "link-a" || hp.OrgID != "org-1" || hp.IsHuman || hp.Outcome != "honeypot" {
		t.Fatalf("honeypot event %+v", hp)
	}
	if !e.mr.Exists(contract.HPDeviceKey(dev.Value)) {
		t.Fatal("device flag missing")
	}
	// Residential address with one device: no IP flag (shared-IP rule).
	if e.mr.Exists(contract.HPIPKey(hp.IPHash)) {
		t.Fatal("IP flag written after a single device")
	}
	// The next request of the device is vetoed: l8.honeypot.hit -> decoy (generated, no decoy URL configured).
	rec = e.get("/a", withCookie(dev), e.userAgent("resident"))
	if rec.Code != 302 || !strings.HasPrefix(rec.Header().Get("Location"), contract.DecoyPrefix) {
		t.Fatalf("post-hit %d %s", rec.Code, rec.Header().Get("Location"))
	}
	ev := e.sink.last(t)
	found := false
	for _, s := range ev.Signals {
		found = found || s.ID == l8trap.IDHoneypot
	}
	if !found || ev.Action != "DECEIVE" {
		t.Fatalf("event %+v", ev)
	}
	// A token replayed from another address records the hit but flags nothing (a crafted link must not flag a visitor).
	pgX := e.loadPage(t, "/a", e.userAgent("resident"))
	tokX := hpTokens(pgX.body)[0]
	victimDev := cookieOf(e.get("/a", func(r *http.Request) { r.RemoteAddr = "203.0.113.77:1" }), "__ab_id")
	e.get(contract.HoneypotPrefix+tokX, withCookie(victimDev), func(r *http.Request) { r.RemoteAddr = "203.0.113.77:1" })
	if victimDev != nil && e.mr.Exists(contract.HPDeviceKey(victimDev.Value)) {
		t.Fatal("honeypot token replayed from another address flagged the visitor")
	}
	// A second device from the same (residential) address corroborates: now the IP is flagged.
	pg2 := e.loadPage(t, "/a", e.userAgent("resident"))
	e.get(contract.HoneypotPrefix+hpTokens(pg2.body)[0], withCookie(pg2.dev), e.userAgent("resident"))
	if !e.mr.Exists(contract.HPIPKey(hp.IPHash)) {
		t.Fatal("IP flag missing after two distinct devices")
	}
}

func TestHoneypotIPFlagRules(t *testing.T) {
	for _, tc := range []struct {
		ua     string
		wantIP bool
	}{
		{"dc-bot", true}, // datacenter: at once
		{"mobile-bot", false},
		{"priv-bot", false},
	} {
		t.Run(tc.ua, func(t *testing.T) {
			e := newTrapEnv(t, nil)
			e.putLink(baseLink("a"))
			pg := e.loadPage(t, "/a", e.userAgent(tc.ua))
			e.get(contract.HoneypotPrefix+hpTokens(pg.body)[0], withCookie(pg.dev), e.userAgent(tc.ua))
			iph := ""
			for _, ev := range e.sink.all() {
				if ev.EventType == contract.EventTypeHoneypot {
					iph = ev.IPHash
				}
			}
			if iph == "" {
				t.Fatal("no honeypot event")
			}
			if got := e.mr.Exists(contract.HPIPKey(iph)); got != tc.wantIP {
				t.Fatalf("IP flag = %v, want %v", got, tc.wantIP)
			}
			if !e.mr.Exists(contract.HPDeviceKey(pg.dev.Value)) {
				t.Fatal("device flag must always be written")
			}
		})
	}
}

// toggleWL whitelists one address once switched on (so the page can be loaded before the whitelist applies).
type toggleWL struct {
	ip string
	on atomic.Bool
}

func (w *toggleWL) Contains(_ string, ip netip.Addr) bool { return w.on.Load() && ip.String() == w.ip }

func TestHoneypotWhitelistExempt(t *testing.T) {
	wl := &toggleWL{ip: "198.51.100.7"}
	e := newTrapEnv(t, func(c *config.Config, o *Options) { o.Whitelist = wl })
	e.putLink(baseLink("a"))
	pg := e.loadPage(t, "/a")
	wl.on.Store(true)
	rec := e.get(contract.HoneypotPrefix+hpTokens(pg.body)[0], withCookie(pg.dev))
	if rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	if e.mr.Exists(contract.HPDeviceKey(pg.dev.Value)) || e.mr.Exists(contract.HPIPKey(e.sink.all()[0].IPHash)) {
		t.Fatal("whitelisted address must never be flagged")
	}
}

func TestCanaryLink(t *testing.T) {
	e := newTrapEnv(t, nil)
	l := baseLink("c")
	l.Canary = true
	e.putLink(l)
	rec := e.get("/c", e.userAgent("dc-crawler"))
	if rec.Code != 302 || !strings.HasPrefix(rec.Header().Get("Location"), contract.DecoyPrefix) {
		t.Fatalf("canary click %d %s", rec.Code, rec.Header().Get("Location"))
	}
	ev := e.sink.last(t)
	hit := false
	for _, s := range ev.Signals {
		hit = hit || s.ID == l8trap.IDCanary
	}
	if !hit || ev.Action != "DECEIVE" {
		t.Fatalf("canary event %+v", ev)
	}
	dev := cookieOf(rec, "__ab_id")
	eventually(t, func() bool {
		return e.mr.Exists(contract.HPDeviceKey(dev.Value)) && e.mr.Exists(contract.HPIPKey(ev.IPHash))
	})
	// The attr is only set for canary links.
	e.putLink(baseLink("n"))
	e.get("/n")
	if rc := e.eng.last(); rc.Attrs[signal.AttrCanary] != "" {
		t.Fatal("canary attr set on a normal link")
	}
}

func TestGeneratedDecoyMaze(t *testing.T) {
	e := newTrapEnv(t, nil)
	l := baseLink("d")
	e.putLink(l)
	bot := e.eng.fn
	e.eng.fn = func(rc *signal.RequestContext, p engine.Policy) engine.Decision {
		if rc.Phase == "" || rc.Phase == signal.PhaseRequest {
			if strings.Contains(rc.UserAgent, "scraper") {
				return engine.Decision{RequestID: rc.RequestID, Action: engine.ActionDeceive, Risk: 95, BotAction: p.BotAction}
			}
		}
		return bot(rc, p)
	}
	rec := e.get("/d", e.userAgent("scraper"))
	loc := rec.Header().Get("Location")
	if rec.Code != 302 || !strings.HasPrefix(loc, contract.DecoyPrefix) || strings.Contains(loc, "decoy.example") {
		t.Fatalf("%d %s", rec.Code, loc)
	}
	if ev := e.sink.last(t); ev.Outcome != "decoy" || ev.DestHost != "" {
		t.Fatalf("redirect event %+v", ev)
	}
	dev := cookieOf(rec, "__ab_id")

	// Following the generated page: 200, noindex, no external resources, deterministic, internal links only.
	pgRec := e.get(loc, withCookie(dev))
	pg2 := e.get(loc, withCookie(dev))
	b1, b2 := body(pgRec), body(pg2)
	if pgRec.Code != 200 || b1 == "" {
		t.Fatalf("decoy page %d", pgRec.Code)
	}
	nonce1 := regexp.MustCompile(`nonce="([^"]+)"`).FindStringSubmatch(b1)[1]
	nonce2 := regexp.MustCompile(`nonce="([^"]+)"`).FindStringSubmatch(b2)[1]
	if strings.ReplaceAll(b1, nonce1, "N") != strings.ReplaceAll(b2, nonce2, "N") {
		t.Fatal("page is not stable for a seed")
	}
	h := pgRec.Header()
	if !strings.Contains(h.Get("X-Robots-Tag"), "noindex") || !strings.Contains(b1, `content="noindex`) || !strings.Contains(h.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatalf("headers %v", h)
	}
	links := regexp.MustCompile(`href="(/__ab/d/[^"]+)"`).FindAllStringSubmatch(b1, -1)
	if len(links) < 6 {
		t.Fatalf("maze links: %d", len(links))
	}
	for _, m := range regexp.MustCompile(`(?:href|src)="([^"]*)"`).FindAllStringSubmatch(b1, -1) {
		if !strings.HasPrefix(m[1], contract.DecoyPrefix) {
			t.Fatalf("non-internal reference %q", m[1])
		}
	}
	// A child page keeps the link attribution; the hit is an outcome=decoy event for the link and flags the device.
	hits := func() (n int, last *contract.DecisionEvent) {
		for _, ev := range e.sink.all() {
			if ev.Outcome == "decoy" && ev.LinkID == "link-d" && ev.Action == "DECEIVE" && ev.Slug == "d" && ev.DestHost == "" {
				n, last = n+1, ev
			}
		}
		return
	}
	before, _ := hits()
	child := e.get(links[0][1], withCookie(dev))
	if child.Code != 200 {
		t.Fatalf("child %d", child.Code)
	}
	if after, last := hits(); after != before+1 || last.IsHuman {
		t.Fatalf("decoy hit event missing: %d -> %d", before, after)
	}
	if !e.mr.Exists(contract.DecoyDeviceKey(dev.Value)) {
		t.Fatal("ab:decoy:d flag missing")
	}
	// Later requests of the device are VetoBot (l8.decoy.followed).
	rec = e.get("/d", withCookie(dev), e.userAgent("second-visit"))
	if rec.Code != 302 || !strings.HasPrefix(rec.Header().Get("Location"), contract.DecoyPrefix) {
		t.Fatalf("followed device %d %s", rec.Code, rec.Header().Get("Location"))
	}
	found := false
	for _, s := range e.sink.last(t).Signals {
		found = found || s.ID == l8trap.IDDecoy
	}
	if !found {
		t.Fatal("l8.decoy.followed missing")
	}
	// A link carrying a reference issued to another address records the hit but never flags the visitor's device.
	other := cookieOf(e.get("/d", e.userAgent("scraper"), func(r *http.Request) { r.RemoteAddr = "203.0.113.50:1" }), "__ab_id")
	otherLoc := e.sink.last(t)
	_ = otherLoc
	victim := e.get(loc, withCookie(other), func(r *http.Request) { r.RemoteAddr = "203.0.113.99:1" })
	if victim.Code != 200 || e.mr.Exists(contract.DecoyDeviceKey(other.Value)) {
		t.Fatalf("crafted decoy link flagged a visitor: %d", victim.Code)
	}
	// A forged link reference is still a decoy page but is never attributed.
	n := len(e.sink.all())
	forged := e.get(contract.DecoyPrefix+"abc~bGluay1k~aaaaaaaa~AAAAAAAAAAAAAAAA", withCookie(dev))
	if forged.Code != 200 || len(e.sink.all()) != n {
		t.Fatalf("forged ref: %d, %d new events", forged.Code, len(e.sink.all())-n)
	}
	// Invalid seeds are 404.
	if rec := e.get(contract.DecoyPrefix + "a%20b"); rec.Code != 404 {
		t.Fatalf("invalid seed %d", rec.Code)
	}
}

func TestDecoyResolutionOrder(t *testing.T) {
	e := newTrapEnv(t, nil)
	l := baseLink("o")
	e.putLink(l)
	rd := func() string {
		return e.h.decoyLocation(l, nil, "iph")
	}
	if !strings.HasPrefix(rd(), contract.DecoyPrefix) {
		t.Fatal("generated decoy expected when nothing is configured")
	}
	org := "https://org-decoy.example/x"
	l.OrgDefaultDecoyURL = &org
	if rd() != org {
		t.Fatalf("org decoy: %s", rd())
	}
	own := "https://link-decoy.example/"
	l.Protection.DecoyURL = &own
	if rd() != own {
		t.Fatalf("link decoy: %s", rd())
	}
	l.Protection.DecoyURL, l.OrgDefaultDecoyURL = nil, nil
	e.cfg.DecoyGenerated = false
	if rd() != "https://decoy.example/" {
		t.Fatalf("AB_DECOY_GENERATED=0 must use AB_DEFAULT_DECOY_URL: %s", rd())
	}
	if got := e.h.decoyLocation(nil, nil, ""); got != "https://decoy.example/" {
		t.Fatalf("no link context: %s", got)
	}
}

// ---- click id ----

func TestClickIDRequestPhase(t *testing.T) {
	e := newTrapEnv(t, nil)
	l := baseLink("t")
	l.DestinationURL = "https://shop.example.com/p?aff=123&ab_cid=old"
	l.Tracking = &contract.Tracking{ClickID: true}
	e.putLink(l)
	l2 := baseLink("off")
	l2.Tracking = &contract.Tracking{ClickID: false, Beacon: false}
	e.putLink(l2)
	l3 := baseLink("bc")
	l3.Tracking = &contract.Tracking{Beacon: true, ClickIDParam: "clk"}
	e.putLink(l3)
	e.eng.fn = func(rc *signal.RequestContext, p engine.Policy) engine.Decision {
		return engine.Decision{RequestID: rc.RequestID, Action: engine.ActionAllow, Risk: 5, BotAction: p.BotAction}
	}
	e.putLink(func() *contract.LinkConfig {
		x := baseLink("s")
		x.Protection.Sensor = "off"
		x.Tracking = &contract.Tracking{ClickID: true}
		return x
	}())
	rec := e.get("/s?utm=1")
	loc := rec.Header().Get("Location")
	u, _ := url.Parse(loc)
	cid := u.Query().Get("ab_cid")
	rid, err := contract.VerifyCID(e.cfg.TokenKey, cid)
	if err != nil || rid != e.sink.last(t).RequestID {
		t.Fatalf("cid %q: %v (event rid %s)", cid, err, e.sink.last(t).RequestID)
	}
	raw, err := e.rdb.Get(context.Background(), contract.CIDKey(rid)).Bytes()
	if err != nil {
		t.Fatal(err)
	}
	var rec2 contract.CIDRecord
	_ = json.Unmarshal(raw, &rec2)
	if rec2.LID != "link-s" || rec2.Org != "org-1" || rec2.DestHost != "shop.example.com" || rec2.DID == "" || rec2.IPH == "" || rec2.TS == 0 {
		t.Fatalf("record %+v", rec2)
	}
	if ttl := e.mr.TTL(contract.CIDKey(rid)); ttl != contract.CIDTTL {
		t.Fatalf("ttl %v", ttl)
	}

	// Existing parameter of the same name is replaced, other parameters kept.
	e.putLink(func() *contract.LinkConfig {
		x := baseLink("r")
		x.Protection.Sensor = "off"
		x.DestinationURL = "https://shop.example.com/p?aff=123&ab_cid=old&z=9"
		x.Tracking = &contract.Tracking{ClickID: true}
		return x
	}())
	u, _ = url.Parse(e.get("/r").Header().Get("Location"))
	q := u.Query()
	if q.Get("aff") != "123" || q.Get("z") != "9" || len(q["ab_cid"]) != 1 || q.Get("ab_cid") == "old" {
		t.Fatalf("query %v", q)
	}

	// Custom param via beacon-only tracking; off links get nothing.
	e.putLink(func() *contract.LinkConfig {
		x := baseLink("bc2")
		x.Protection.Sensor = "off"
		x.Tracking = &contract.Tracking{Beacon: true, ClickIDParam: "clk"}
		return x
	}())
	u, _ = url.Parse(e.get("/bc2").Header().Get("Location"))
	if u.Query().Get("clk") == "" || u.Query().Get("ab_cid") != "" {
		t.Fatalf("custom param: %s", u)
	}
	e.putLink(func() *contract.LinkConfig {
		x := baseLink("no")
		x.Protection.Sensor = "off"
		x.Tracking = &contract.Tracking{}
		return x
	}())
	if loc := e.get("/no").Header().Get("Location"); strings.Contains(loc, "ab_cid=") || strings.Contains(loc, "clk=") {
		t.Fatalf("tracking off: %s", loc)
	}
	// Bot decoys and fallbacks never carry a cid.
	e.putLink(func() *contract.LinkConfig {
		x := baseLink("bot")
		x.Protection.Sensor = "off"
		x.Tracking = &contract.Tracking{ClickID: true}
		return x
	}())
	e.eng.fn = decide(engine.ActionDeceive)
	if loc := e.get("/bot").Header().Get("Location"); strings.Contains(loc, "ab_cid=") {
		t.Fatalf("decoy carries a cid: %s", loc)
	}
	e.eng.fn = decide(engine.ActionAllow)
	x := baseLink("geo")
	x.Protection.Sensor = "off"
	x.Tracking = &contract.Tracking{ClickID: true}
	x.GeoFence = &contract.GeoFence{Mode: "allow", Countries: []string{"ZZ"}}
	fb := "https://fallback.example/"
	x.FallbackURL = &fb
	e.putLink(x)
	e.eng.fn = func(rc *signal.RequestContext, p engine.Policy) engine.Decision {
		rc.Enrich.Country = "CH"
		return engine.Decision{RequestID: rc.RequestID, Action: engine.ActionAllow, BotAction: p.BotAction}
	}
	if loc := e.get("/geo").Header().Get("Location"); loc != fb {
		t.Fatalf("fallback: %s", loc)
	}
}

func TestClickIDSensorAndChallengePhase(t *testing.T) {
	e := newTrapEnv(t, nil)
	l := baseLink("sp")
	l.Tracking = &contract.Tracking{ClickID: true}
	e.putLink(l)
	e.script(engine.ActionAllow, engine.ActionAllow, nil)
	pg := e.loadPage(t, "/sp")
	res := e.collect(t, pg, samplePayload(t))
	cid := mustCID(t, res.U)
	if rid, err := contract.VerifyCID(e.cfg.TokenKey, cid); err != nil || rid == "" || !e.mr.Exists(contract.CIDKey(rid)) {
		t.Fatalf("sensor-phase cid %q %v", cid, err)
	}
	// Challenge phase (PoW) ALLOW also carries it, with the request-phase request id.
	pl := baseLink("pw")
	pl.Protection.ChallengeType = "pow"
	pl.Tracking = &contract.Tracking{ClickID: true}
	e.putLink(pl)
	e.script(engine.ActionAllow, engine.ActionChallenge, func(*signal.RequestContext) engine.Action { return engine.ActionAllow })
	pg2, pp := e.toPow(t, "pw", samplePayload(t))
	n := solve(t, e.cfg.TokenKey, pp.boot.T, e.now)
	out := e.verify(contract.PowVerifyPath, verifyBodyJSON(pp.boot.T, n, nil), pg2.dev)
	cid2 := mustCID(t, out.U)
	rid2, err := contract.VerifyCID(e.cfg.TokenKey, cid2)
	if err != nil || !e.mr.Exists(contract.CIDKey(rid2)) || e.sink.last(t).RequestID != rid2 {
		t.Fatalf("challenge-phase cid %q %v", cid2, err)
	}
}

func mustCID(t *testing.T, loc string) string {
	t.Helper()
	u, err := url.Parse(loc)
	if err != nil || u.Query().Get("ab_cid") == "" {
		t.Fatalf("no cid in %q", loc)
	}
	return u.Query().Get("ab_cid")
}

// ---- beacon / pixel ----

func (e *trapEnv) trackedClick(t *testing.T, slug string) (cid, rid, destHost string) {
	t.Helper()
	l := baseLink(slug)
	l.Protection.Sensor = "off"
	l.Tracking = &contract.Tracking{ClickID: true, Beacon: true}
	e.putLink(l)
	e.eng.fn = func(rc *signal.RequestContext, p engine.Policy) engine.Decision {
		if rc.Phase == signal.PhaseBeacon {
			return engine.Decision{RequestID: rc.RequestID, Phase: rc.Phase, Action: engine.ActionAllow, Risk: 5}
		}
		return engine.Decision{RequestID: rc.RequestID, Action: engine.ActionAllow, Risk: 5, BotAction: p.BotAction}
	}
	rec := e.get("/"+slug, withCookie(nil))
	loc := rec.Header().Get("Location")
	cid = mustCID(t, loc)
	rid, _ = contract.VerifyCID(e.cfg.TokenKey, cid)
	u, _ := url.Parse(loc)
	return cid, rid, u.Hostname()
}

func (e *trapEnv) beacon(body string, mut ...func(*http.Request)) *httptest.ResponseRecorder {
	return e.post(contract.BeaconCollectPath, body, append([]func(*http.Request){func(r *http.Request) {
		r.Header.Set("Content-Type", "text/plain")
	}}, mut...)...)
}

func origin(o string) func(*http.Request) { return func(r *http.Request) { r.Header.Set("Origin", o) } }

func TestBeaconCollect(t *testing.T) {
	e := newTrapEnv(t, nil)
	cid, rid, host := e.trackedClick(t, "b1")
	good := `{"v":1,"cid":"` + cid + `","l6":{"durMs":900,"events":{"n":3,"trusted":3,"untrusted":0}},"nav":{"views":1,"dwellMs":4200,"visible":true}}`
	n0 := len(e.sink.all())

	// Wrong origin host: dropped, 204, nothing recorded, the cid is NOT burnt.
	if rec := e.beacon(good, origin("https://evil.example")); rec.Code != 204 || len(e.sink.all()) != n0 {
		t.Fatalf("origin mismatch: %d, %d events", rec.Code, len(e.sink.all())-n0)
	}
	// Bad cid, bad json, oversize: always 204, nothing recorded.
	for name, b := range map[string]string{
		"bad cid":  `{"v":1,"cid":"abc.def"}`,
		"bad json": `{{{`,
		"oversize": `{"v":1,"cid":"` + cid + `","pad":"` + strings.Repeat("x", 9000) + `"}`,
		"bad v":    `{"v":2,"cid":"` + cid + `"}`,
	} {
		if rec := e.beacon(b, origin("https://"+host)); rec.Code != 204 || len(e.sink.all()) != n0 {
			t.Fatalf("%s: %d, %d events", name, rec.Code, len(e.sink.all())-n0)
		}
	}
	// Valid beacon: behavior event, phase beacon, the click's request id.
	rec := e.beacon(good, origin("https://"+host))
	if rec.Code != 204 || rec.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("collect %d %v", rec.Code, rec.Header())
	}
	ev := e.sink.last(t)
	if ev.EventType != contract.EventTypeBehavior || ev.Phase != contract.PhaseBeacon || ev.RequestID != rid || ev.OrgID != "org-1" || ev.LinkID != "link-b1" {
		t.Fatalf("beacon event %+v", ev)
	}
	rc := e.eng.last()
	if rc.Phase != signal.PhaseBeacon || rc.Beacon == nil || rc.Beacon.Nav == nil || rc.Beacon.Nav.DwellMs != 4200 || rc.Behavior == nil || rc.Behavior.DurMs != 900 {
		t.Fatalf("rc %+v", rc)
	}
	// Once per cid.
	n1 := len(e.sink.all())
	if rec := e.beacon(good, origin("https://"+host)); rec.Code != 204 || len(e.sink.all()) != n1 {
		t.Fatalf("replay accepted: %d", len(e.sink.all())-n1)
	}
	if !e.mr.Exists(contract.CIDSeenKey(rid)) {
		t.Fatal("seen marker missing")
	}
	// No Origin header (e.g. sendBeacon fallback in some browsers) is accepted, GET is 204 and ignored.
	cid2, _, _ := e.trackedClick(t, "b2")
	n2 := len(e.sink.all())
	if rec := e.beacon(`{"v":1,"cid":"` + cid2 + `"}`); rec.Code != 204 || len(e.sink.all()) != n2+1 {
		t.Fatalf("no-origin: %d", rec.Code)
	}
	if rec := e.get(contract.BeaconCollectPath); rec.Code != 204 {
		t.Fatalf("GET %d", rec.Code)
	}
	// Preflight.
	req := httptest.NewRequest(http.MethodOptions, contract.BeaconCollectPath, nil)
	req.Host = "localhost"
	rr := httptest.NewRecorder()
	e.h.ServeHTTP(rr, req)
	if rr.Code != 204 || rr.Header().Get("Access-Control-Allow-Methods") == "" {
		t.Fatalf("OPTIONS %d", rr.Code)
	}
}

func TestBeaconRateLimitAndUnknownCid(t *testing.T) {
	e := newTrapEnv(t, nil)
	cid, _, host := e.trackedClick(t, "rl")
	forged := contract.SignCID(e.cfg.TokenKey, "no-such-request")
	n0 := len(e.sink.all())
	if rec := e.beacon(`{"v":1,"cid":"`+forged+`"}`, origin("https://"+host)); rec.Code != 204 || len(e.sink.all()) != n0 {
		t.Fatal("unknown rid recorded")
	}
	for i := 0; i < beaconRatePerMin+5; i++ {
		e.beacon(`{"v":1,"cid":"`+forged+`"}`, origin("https://"+host))
	}
	// The valid beacon of this IP is now rate limited (still 204, nothing recorded).
	n1 := len(e.sink.all())
	if rec := e.beacon(`{"v":1,"cid":"`+cid+`"}`, origin("https://"+host)); rec.Code != 204 || len(e.sink.all()) != n1 {
		t.Fatalf("rate limit not applied: %d new events", len(e.sink.all())-n1)
	}
	// Another address is not limited.
	if rec := e.beacon(`{"v":1,"cid":"`+cid+`"}`, origin("https://"+host), func(r *http.Request) { r.RemoteAddr = "203.0.113.9:1111" }); rec.Code != 204 || len(e.sink.all()) != n1+1 {
		t.Fatalf("other ip: %d", len(e.sink.all())-n1)
	}
}

func TestBeaconObservesBotVerdict(t *testing.T) {
	e := newTrapEnv(t, nil)
	cid, _, host := e.trackedClick(t, "ob")
	var mu sync.Mutex
	var calls []obsCall
	e.h.observer = observerFunc(func(dh, iph, verdict string) {
		mu.Lock()
		calls = append(calls, obsCall{dh, iph, verdict})
		mu.Unlock()
	})
	// Behaviour says bot: post-hoc observe runs with the click's device hash.
	e.eng.fn = func(rc *signal.RequestContext, p engine.Policy) engine.Decision {
		return engine.Decision{RequestID: rc.RequestID, Phase: rc.Phase, Action: engine.ActionDeceive, Risk: 90}
	}
	// The record carries no device hash here, so only the key path is exercised: nothing to observe, no panic.
	if rec := e.beacon(`{"v":1,"cid":"`+cid+`","nav":{"views":1,"dwellMs":50,"visible":false}}`, origin("https://"+host)); rec.Code != 204 {
		t.Fatal(rec.Code)
	}
	if ev := e.sink.last(t); ev.EventType != contract.EventTypeBehavior || ev.Action != "DECEIVE" {
		t.Fatalf("%+v", ev)
	}
}

type observerFunc func(dh, iph, verdict string)

func (f observerFunc) Observe(_ context.Context, dh, iph, verdict string) error {
	f(dh, iph, verdict)
	return nil
}

func TestBeaconScript(t *testing.T) {
	e := newTrapEnv(t, nil)
	if rec := e.get(contract.BeaconScriptPath); rec.Code != 404 {
		t.Fatalf("no beacon in the manifest: %d", rec.Code)
	}
	writeBeaconBundle(t, e.dir, "b1a2c3", "/* beacon */")
	e.h.bundle.reload()
	rec := e.get(contract.BeaconScriptPath)
	h := rec.Header()
	if rec.Code != 200 || body(rec) != "/* beacon */" || h.Get("Cache-Control") != "public, max-age=3600" ||
		h.Get("Access-Control-Allow-Origin") != "*" || !strings.HasPrefix(h.Get("Content-Type"), "text/javascript") || h.Get("ETag") == "" {
		t.Fatalf("%d %v", rec.Code, h)
	}
	rec2 := e.get(contract.BeaconScriptPath, func(r *http.Request) { r.Header.Set("If-None-Match", h.Get("ETag")) })
	if rec2.Code != 304 {
		t.Fatalf("etag %d", rec2.Code)
	}
}

func TestPixel(t *testing.T) {
	e := newTrapEnv(t, nil)
	cid, rid, _ := e.trackedClick(t, "px")
	rec := e.get(contract.ConversionPixelPath + "?cid=" + url.QueryEscape(cid) + "&v=19.90&c=chf&id=order-77")
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "image/gif" || rec.Header().Get("Cache-Control") != "no-store" ||
		!strings.HasPrefix(body(rec), "GIF89a") {
		t.Fatalf("pixel %d %v", rec.Code, rec.Header())
	}
	evs := e.conv.all()
	if len(evs) != 1 {
		t.Fatalf("conversions: %d", len(evs))
	}
	ev := evs[0]
	if ev.RequestID != rid || ev.OrgID != "org-1" || ev.LinkID != "link-px" || ev.ConversionID != "order-77" || ev.Value != 19.9 ||
		ev.Currency != "CHF" || ev.Source != contract.ConversionSourcePixel || ev.EventID == "" || ev.TS.IsZero() {
		t.Fatalf("event %+v", ev)
	}
	// Defaults: conversion id = request id, junk value ignored.
	e.get(contract.ConversionPixelPath + "?cid=" + url.QueryEscape(cid) + "&v=abc&c=12&id=" + strings.Repeat("x", 200))
	if ev := e.conv.all()[1]; ev.ConversionID != rid || ev.Value != 0 || ev.Currency != "" {
		t.Fatalf("defaults %+v", ev)
	}
	// Bad / missing / unknown cid: still 200 + gif, nothing published.
	for _, q := range []string{"", "?cid=x.y", "?cid=" + contract.SignCID(e.cfg.TokenKey, "nope")} {
		rec := e.get(contract.ConversionPixelPath + q)
		if rec.Code != 200 || !strings.HasPrefix(body(rec), "GIF89a") {
			t.Fatalf("%q: %d", q, rec.Code)
		}
	}
	if len(e.conv.all()) != 2 {
		t.Fatalf("published %d", len(e.conv.all()))
	}
}

// ---- escalation floor (real engine + real l3browser) ----

func cdpPayload(t *testing.T) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(samplePayload(t)), &m); err != nil {
		t.Fatal(err)
	}
	l3, _ := m["l3"].(map[string]any)
	if l3 == nil {
		l3 = map[string]any{}
	}
	l3["cdp"] = true
	m["l3"] = l3
	b, _ := json.Marshal(m)
	return string(b)
}

func TestEscalationFloorEndToEnd(t *testing.T) {
	for _, tc := range []struct {
		name, mode, ctype string
		wantPow           bool
	}{
		{"balanced pow", "balanced", "pow", true},
		{"strict pow", "strict", "pow", true},
		{"balanced interactive", "balanced", "interactive", true},
		{"balanced invisible fail-open", "balanced", "invisible", false},
		{"permissive pow", "permissive", "pow", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTrapEnv(t, nil, l3browser.New())
			l := baseLink("e")
			l.Protection.Mode, l.Protection.ChallengeType, l.Protection.Sensor = tc.mode, tc.ctype, "always"
			e.putLink(l)
			pg := e.loadPage(t, "/e")
			res := e.collect(t, pg, cdpPayload(t))
			if tc.wantPow {
				if !strings.HasPrefix(res.U, contract.PowPagePath+"?t=") {
					t.Fatalf("expected the PoW URL, got %q", res.U)
				}
				ev := e.sink.last(t)
				if ev.Action != "CHALLENGE" || ev.Outcome != contract.OutcomePow {
					t.Fatalf("event %+v", ev)
				}
				return
			}
			if !strings.HasPrefix(res.U, "https://shop.example.com/") {
				t.Fatalf("expected the destination, got %q", res.U)
			}
			if ev := e.sink.last(t); ev.EventType != contract.EventTypeChallengePass {
				t.Fatalf("event %+v", ev)
			}
		})
	}
}

func TestEscalationFloorEnvOverride(t *testing.T) {
	// AB_ESCALATE_ON="" disables the floor: the same CDP payload reaches the destination on balanced/pow.
	e := newTrapEnv(t, func(c *config.Config, o *Options) { c.EscalateOnSet, c.EscalateOn = true, nil }, l3browser.New())
	l := baseLink("e")
	l.Protection.ChallengeType = "pow"
	e.putLink(l)
	pg := e.loadPage(t, "/e")
	if res := e.collect(t, pg, cdpPayload(t)); !strings.HasPrefix(res.U, "https://shop.example.com/") {
		t.Fatalf("floor disabled: %q", res.U)
	}
	// A listed signal that the payload does not trigger changes nothing.
	e2 := newTrapEnv(t, func(c *config.Config, o *Options) { c.EscalateOnSet, c.EscalateOn = true, []string{"l3.tamper.native"} }, l3browser.New())
	e2.putLink(l)
	pg = e2.loadPage(t, "/e")
	if res := e2.collect(t, pg, cdpPayload(t)); !strings.HasPrefix(res.U, "https://shop.example.com/") {
		t.Fatalf("other signal list: %q", res.U)
	}
}

// writeBeaconBundle adds a beacon script and its manifest entry to dir.
func writeBeaconBundle(t testing.TB, dir, buildID, js string) {
	t.Helper()
	bf := "beacon." + buildID + ".js"
	if err := os.WriteFile(filepath.Join(dir, bf), []byte(js), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha512.Sum384([]byte(js))
	mp := filepath.Join(dir, "manifest.json")
	raw, _ := os.ReadFile(mp)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	m["beacon"] = map[string]any{"file": bf, "sri": "sha384-" + base64.StdEncoding.EncodeToString(sum[:])}
	out, _ := json.Marshal(m)
	if err := os.WriteFile(mp, out, 0o644); err != nil {
		t.Fatal(err)
	}
}
