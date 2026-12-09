package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"antibot/decision/engine"
	"antibot/decision/signal"
	"antibot/edge/internal/captcha"
	"antibot/edge/internal/challenge"
	"antibot/internal/contract"
)

const testCaptchaKey = "0123456789abcdef0123456789abcdef-test"

// fakeSiteverify answers every siteverify call with a canned body and records the posted forms.
type fakeSiteverify struct {
	srv   *httptest.Server
	mu    sync.Mutex
	body  map[string]any
	code  int
	forms []url.Values
}

func newFakeSiteverify(t *testing.T) *fakeSiteverify {
	f := &fakeSiteverify{code: 200}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.mu.Lock()
		f.forms = append(f.forms, r.PostForm)
		code, b := f.code, f.body
		f.mu.Unlock()
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(b)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeSiteverify) set(code int, body map[string]any) {
	f.mu.Lock()
	f.code, f.body = code, body
	f.mu.Unlock()
}

func (f *fakeSiteverify) pass(host string, now time.Time) {
	f.set(200, map[string]any{"success": true, "hostname": host, "challenge_ts": now.UTC().Format(time.RFC3339)})
}

func (f *fakeSiteverify) calls() []url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]url.Values(nil), f.forms...)
}

type capEnv struct {
	*chalEnv
	sv *fakeSiteverify
}

// newCapEnv is a chalEnv whose org "org-1" has the given provider; provider "" leaves the org without one.
func newCapEnv(t *testing.T, provider string, mut func(*configT)) *capEnv {
	t.Helper()
	sv := newFakeSiteverify(t)
	e := newChalEnv(t, func(c *configT, _ *Options) {
		c.Captcha.Key = []byte(testCaptchaKey)
		c.Captcha.EscalateInteractive = true
		c.Captcha.VerifyURL = map[string]string{"turnstile": sv.srv.URL, "hcaptcha": sv.srv.URL, "recaptcha": sv.srv.URL}
		if mut != nil {
			mut(c)
		}
	})
	ce := &capEnv{chalEnv: e, sv: sv}
	if provider != "" {
		ce.setOrg(provider, 0.5, true)
	}
	return ce
}

func (e *capEnv) setOrg(provider string, minScore float64, useInteractive bool) {
	key, _ := captcha.DeriveKey([]byte(testCaptchaKey))
	enc, _ := captcha.Encrypt(key, make([]byte, 12), "the-secret")
	b, _ := json.Marshal(map[string]any{"v": 1, "provider": provider, "siteKey": "SITEKEY-1", "secretEnc": enc, "minScore": minScore, "useForInteractive": useInteractive})
	e.mr.Set(captcha.OrgCfgKey+"org-1", string(b))
	e.h.capStore = captcha.NewStore(e.rdb, []byte(testCaptchaKey), time.Millisecond) // a fresh cache
}

// capLink is a captcha link; sensorOff makes the request phase answer the CHALLENGE directly.
func (e *capEnv) capLink(slug, mode string, sensorOff bool) {
	l := baseLink(slug)
	l.Protection.Mode, l.Protection.ChallengeType = mode, "captcha"
	if sensorOff {
		l.Protection.Sensor = "off"
	}
	e.putLink(l)
}

type capPage struct {
	rec  *httptest.ResponseRecorder
	body string
	boot challenge.CaptchaBoot
}

func (e *capEnv) getCap(t *testing.T, u string, mut ...func(*http.Request)) capPage {
	t.Helper()
	rec := e.get(u, mut...)
	if rec.Code != 200 {
		t.Fatalf("captcha page %s: %d %s", u, rec.Code, body(rec))
	}
	p := capPage{rec: rec, body: body(rec)}
	parseBoot(t, p.body, &p.boot)
	return p
}

func capBody(ticket, token string) string {
	b, _ := json.Marshal(map[string]any{"v": 1, "t": ticket, "token": token})
	return string(b)
}

func (e *capEnv) lastEvent(phase string) *contract.DecisionEvent {
	var out *contract.DecisionEvent
	for _, ev := range e.sink.all() {
		if ev.Phase == phase {
			out = ev
		}
	}
	return out
}

func TestCaptchaDirectFlowSolvedFailedAndReplay(t *testing.T) {
	for _, prov := range []string{"turnstile", "hcaptcha", "recaptcha_v2"} {
		t.Run(prov, func(t *testing.T) {
			e := newCapEnv(t, prov, nil)
			e.capLink("c1", "balanced", true)
			e.script(engine.ActionChallenge, engine.ActionChallenge, chalAllow)
			e.sv.pass("localhost", e.now)

			rec := e.get("/c1")
			bd := body(rec)
			if rec.Code != 200 || !strings.Contains(bd, "Checking your browser") {
				t.Fatalf("expected the provider page, got %d %.200s", rec.Code, bd)
			}
			var boot challenge.CaptchaBoot
			parseBoot(t, bd, &boot)
			dev := cookieOf(rec, "__ab_id")
			if boot.Prov != prov || boot.Site != "SITEKEY-1" || boot.V != contract.CaptchaVerifyPath || boot.T == "" || !strings.HasPrefix(boot.Alt, contract.PowPagePath+"?t=") {
				t.Fatalf("boot %+v", boot)
			}
			csp := rec.Header().Get("Content-Security-Policy")
			nonce := nonceRe.FindStringSubmatch(bd)
			if nonce == nil || csp != challenge.CaptchaCSP(nonce[1], prov) {
				t.Fatalf("csp %q", csp)
			}
			if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("X-Robots-Tag") != "noindex" || !strings.Contains(bd, `role="status"`) {
				t.Fatalf("headers %v", rec.Header())
			}
			switch prov {
			case "turnstile":
				mustContain(t, csp, "script-src 'nonce-"+nonce[1]+"' https://challenges.cloudflare.com", "frame-src https://challenges.cloudflare.com", "connect-src 'self' https://challenges.cloudflare.com")
				mustNotContain(t, csp, "hcaptcha", "google")
			case "hcaptcha":
				mustContain(t, csp, "https://hcaptcha.com https://*.hcaptcha.com", "frame-src https://hcaptcha.com https://*.hcaptcha.com")
				mustNotContain(t, csp, "cloudflare", "google")
			default:
				mustContain(t, csp, "https://www.google.com/recaptcha/ https://www.gstatic.com/recaptcha/", "frame-src https://www.google.com/recaptcha/")
				mustNotContain(t, csp, "cloudflare", "hcaptcha")
			}
			// page reloads work until the ticket is consumed
			if again := e.get(contract.CaptchaPagePath + "?t=" + url.QueryEscape(boot.T)); again.Code != 200 {
				t.Fatalf("reload %d", again.Code)
			}
			if ev := e.sink.last(t); ev.Outcome != contract.OutcomePow || ev.Action != "CHALLENGE" || ev.CaptchaProvider != prov {
				t.Fatalf("request event %+v", ev)
			}

			res := e.verify(contract.CaptchaVerifyPath, capBody(boot.T, "provider-token-xyz"), dev)
			if res.rec.Code != 200 || !strings.HasPrefix(res.U, "https://shop.example.com/p?aff=123") || res.clr == nil {
				t.Fatalf("verify %d %q clr=%v", res.rec.Code, res.U, res.clr)
			}
			calls := e.sv.calls()
			if len(calls) != 1 || calls[0].Get("secret") != "the-secret" || calls[0].Get("response") != "provider-token-xyz" {
				t.Fatalf("siteverify forms %v", calls)
			}
			if _, has := calls[0]["remoteip"]; has {
				t.Fatal("remoteip sent")
			}
			if (prov == "turnstile") != (calls[0].Get("idempotency_key") != "") {
				t.Fatalf("idempotency_key %v", calls[0])
			}
			rc := e.lastChal()
			if rc.Attrs["captcha_status"] != "solved" || rc.Attrs["captcha_provider"] != prov || rc.Phase != signal.PhaseChallenge {
				t.Fatalf("attrs %v", rc.Attrs)
			}
			ev := e.lastEvent(contract.PhaseChallenge)
			if ev.EventType != contract.EventTypeChallengePass || ev.CaptchaProvider != prov || ev.CaptchaStatus != "solved" || !ev.IsHuman {
				t.Fatalf("challenge event %+v", ev)
			}
			if j, _ := json.Marshal(ev); strings.Contains(string(j), "provider-token-xyz") || strings.Contains(string(j), "the-secret") {
				t.Fatal("token or secret leaked into the event")
			}
			if strings.Contains(e.logbuf.String(), "provider-token-xyz") || strings.Contains(e.logbuf.String(), "the-secret") {
				t.Fatal("token or secret leaked into the log")
			}
			// consumed ticket: decoy + challenge_fail
			again := e.verify(contract.CaptchaVerifyPath, capBody(boot.T, "provider-token-xyz"), dev)
			if !e.isDecoy(again.U) || again.clr != nil {
				t.Fatalf("replay %q", again.U)
			}
			if ev := e.lastEvent(contract.PhaseChallenge); ev.EventType != contract.EventTypeChallengeFail || ev.CaptchaStatus != "failed" {
				t.Fatalf("replay event %+v", ev)
			}
			if len(e.sv.calls()) != 1 {
				t.Fatal("a consumed ticket must not reach the provider")
			}
		})
	}
}

func mustContain(t *testing.T, s string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(s, p) {
			t.Errorf("%q lacks %q", s, p)
		}
	}
}

func mustNotContain(t *testing.T, s string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if strings.Contains(s, p) {
			t.Errorf("%q contains %q", s, p)
		}
	}
}

func (e *capEnv) startDirect(t *testing.T, slug string) (capPage, *http.Cookie) {
	t.Helper()
	rec := e.get("/" + slug)
	p := capPage{rec: rec, body: body(rec)}
	if rec.Code != 200 {
		t.Fatalf("expected provider page: %d %.200s", rec.Code, p.body)
	}
	parseBoot(t, p.body, &p.boot)
	return p, cookieOf(rec, "__ab_id")
}

func TestCaptchaVerificationRules(t *testing.T) {
	cases := []struct {
		name  string
		prov  string
		resp  func(f *fakeSiteverify, now time.Time)
		want  string // decoy | dest
		state string // captcha_status
	}{
		{"rejected", "turnstile", func(f *fakeSiteverify, _ time.Time) {
			f.set(200, map[string]any{"success": false, "error-codes": []string{"invalid-input-response"}})
		}, "decoy", "failed"},
		{"wrong hostname", "hcaptcha", func(f *fakeSiteverify, n time.Time) { f.pass("evil.example", n) }, "decoy", "failed"},
		{"stale challenge_ts", "turnstile", func(f *fakeSiteverify, n time.Time) { f.pass("localhost", n.Add(-6*time.Minute)) }, "decoy", "failed"},
		{"v3 wrong action", "recaptcha_v3", func(f *fakeSiteverify, n time.Time) {
			f.set(200, map[string]any{"success": true, "hostname": "localhost", "challenge_ts": n.UTC().Format(time.RFC3339), "action": "login", "score": 0.9})
		}, "decoy", "failed"},
		{"v3 ok", "recaptcha_v3", func(f *fakeSiteverify, n time.Time) {
			f.set(200, map[string]any{"success": true, "hostname": "localhost", "challenge_ts": n.UTC().Format(time.RFC3339), "action": "ab_challenge", "score": 0.9})
		}, "dest", "solved"},
		{"provider 5xx fails open", "turnstile", func(f *fakeSiteverify, _ time.Time) { f.set(503, map[string]any{}) }, "dest", "error"},
		{"empty hostname accepted in dev", "turnstile", func(f *fakeSiteverify, n time.Time) { f.pass("", n) }, "dest", "solved"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newCapEnv(t, c.prov, nil)
			e.capLink("r1", "balanced", true)
			e.script(engine.ActionChallenge, engine.ActionChallenge, chalAllow)
			c.resp(e.sv, e.now)
			p, dev := e.startDirect(t, "r1")
			res := e.verify(contract.CaptchaVerifyPath, capBody(p.boot.T, "tok"), dev)
			if c.want == "decoy" && (!e.isDecoy(res.U) || res.clr != nil) {
				t.Fatalf("want decoy, got %q", res.U)
			}
			if c.want == "dest" && (!strings.HasPrefix(res.U, "https://shop.example.com/") || res.clr == nil) {
				t.Fatalf("want destination, got %q", res.U)
			}
			if got := e.lastChal().Attrs["captcha_status"]; got != c.state {
				t.Fatalf("captcha_status %q want %q", got, c.state)
			}
			ev := e.lastEvent(contract.PhaseChallenge)
			if c.want == "decoy" && ev.EventType != contract.EventTypeChallengeFail {
				t.Fatalf("event %+v", ev)
			}
			if c.state == "error" && (ev.EventType != contract.EventTypeChallengePass || ev.Action != "ALLOW") {
				t.Fatalf("fail-open event %+v", ev)
			}
			if n := testutil.ToFloat64(e.h.metrics.captchaVerify.WithLabelValues(c.prov, c.state)); n != 1 {
				t.Fatalf("ab_captcha_verify_total{%s,%s} = %v", c.prov, c.state, n)
			}
		})
	}
}

func TestCaptchaV3LowScoreIsEvidenceNotAVerdict(t *testing.T) {
	e := newCapEnv(t, "recaptcha_v3", nil)
	e.setOrg("recaptcha_v3", 0.7, true)
	e.capLink("v3", "balanced", true)
	e.script(engine.ActionChallenge, engine.ActionChallenge, chalAllow)
	e.sv.set(200, map[string]any{"success": true, "hostname": "localhost", "challenge_ts": e.now.UTC().Format(time.RFC3339), "action": "ab_challenge", "score": 0.4})
	p, dev := e.startDirect(t, "v3")
	e.verify(contract.CaptchaVerifyPath, capBody(p.boot.T, "tok"), dev)
	a := e.lastChal().Attrs
	if a["captcha_status"] != "failed" || a["captcha_reason"] != "low_score" || a["captcha_score"] != "0.40" {
		t.Fatalf("attrs %v", a)
	}
}

func TestCaptchaSensorPhaseEscalation(t *testing.T) {
	e := newCapEnv(t, "turnstile", nil)
	e.capLink("s1", "balanced", false)
	e.script(engine.ActionAllow, engine.ActionChallenge, chalAllow)
	pg := e.loadPage(t, "/s1")
	res := e.collect(t, pg, samplePayload(t))
	if !strings.HasPrefix(res.U, contract.CaptchaPagePath+"?t=") {
		t.Fatalf("sensor answer %q", res.U)
	}
	if ev := e.lastEvent(contract.PhaseSensor); ev.Outcome != contract.OutcomePow || ev.CaptchaProvider != "turnstile" {
		t.Fatalf("sensor event %+v", ev)
	}
	e.sv.pass("localhost", e.now)
	cp := e.getCap(t, res.U, func(r *http.Request) { r.AddCookie(pg.dev) })
	out := e.verify(contract.CaptchaVerifyPath, capBody(cp.boot.T, "tok"), pg.dev)
	if !strings.HasPrefix(out.U, "https://shop.example.com/") || out.clr == nil {
		t.Fatalf("verify %q", out.U)
	}
	if rc := e.lastChal(); len(rc.Prior) == 0 || rc.Path != "/s1" {
		t.Fatalf("challenge phase must replay the prior: %+v", rc)
	}
}

func TestCaptchaFallbacks(t *testing.T) {
	t.Run("no provider behaves as pow", func(t *testing.T) {
		e := newCapEnv(t, "", nil)
		e.capLink("f1", "balanced", true)
		e.script(engine.ActionChallenge, engine.ActionChallenge, chalAllow)
		pp := e.getPow(t, "/f1")
		if pp.boot.V != contract.PowVerifyPath {
			t.Fatalf("%+v", pp.boot)
		}
		if n := testutil.ToFloat64(e.h.metrics.captchaFallback.WithLabelValues("no_provider")); n != 1 {
			t.Fatalf("fallback metric %v", n)
		}
	})
	t.Run("no AB_CAPTCHA_KEY treats every org as none", func(t *testing.T) {
		e := newCapEnv(t, "turnstile", func(c *configT) { c.Captcha.Key = nil })
		e.h.capStore = captcha.NewStore(e.rdb, nil, time.Millisecond)
		e.capLink("f2", "balanced", true)
		e.script(engine.ActionChallenge, engine.ActionChallenge, chalAllow)
		e.getPow(t, "/f2")
	})
	t.Run("permissive behaves as invisible", func(t *testing.T) {
		e := newCapEnv(t, "turnstile", nil)
		e.capLink("f3", "permissive", true)
		e.script(engine.ActionChallenge, engine.ActionChallenge, chalAllow)
		rec := e.get("/f3")
		if rec.Code != 200 || strings.Contains(body(rec), "ab-boot") || strings.Contains(rec.Header().Get("Content-Security-Policy"), "cloudflare") {
			t.Fatalf("permissive got a captcha: %d %.200s", rec.Code, body(rec))
		}
	})
}

func TestCaptchaPageRejectsBadTicketsAndProviderChange(t *testing.T) {
	e := newCapEnv(t, "hcaptcha", nil)
	e.capLink("b1", "balanced", true)
	e.script(engine.ActionChallenge, engine.ActionChallenge, chalAllow)
	p, dev := e.startDirect(t, "b1")
	for _, u := range []string{contract.CaptchaPagePath, contract.CaptchaPagePath + "?t=garbage", contract.CaptchaPagePath + "?t=" + url.QueryEscape(p.boot.Alt)} {
		if rec := e.get(u); rec.Code != 404 {
			t.Errorf("%s: %d", u, rec.Code)
		}
	}
	// a PoW ticket is not a captcha ticket and vice versa
	if res := e.verify(contract.PowVerifyPath, capBody(p.boot.T, "x"), dev); !e.isDecoy(res.U) {
		t.Fatalf("captcha ticket on the PoW route: %q", res.U)
	}
	// the org switched provider after the page was served: the page is gone, a verify fails open
	e.setOrg("turnstile", 0.5, true)
	if rec := e.get(contract.CaptchaPagePath + "?t=" + url.QueryEscape(p.boot.T)); rec.Code != 404 {
		t.Fatalf("page after provider change: %d", rec.Code)
	}
	e.sv.pass("localhost", e.now)
	res := e.verify(contract.CaptchaVerifyPath, capBody(p.boot.T, "x"), dev)
	if !strings.HasPrefix(res.U, "https://shop.example.com/") || e.lastChal().Attrs["captcha_status"] != "error" {
		t.Fatalf("provider change must fail open: %q %v", res.U, e.lastChal().Attrs)
	}
	if rec := e.post(contract.CaptchaVerifyPath, strings.Repeat("a", 20000)); !e.isDecoy(strings.Trim(strings.TrimPrefix(body(rec), `{"u":"`), `"}`+"\n")) {
		t.Fatalf("oversized body: %s", body(rec))
	}
	if rec := e.get(contract.CaptchaVerifyPath); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET verify: %d", rec.Code)
	}
}

func TestAltPowRoundFromCaptchaPageFailsOpen(t *testing.T) {
	e := newCapEnv(t, "turnstile", nil)
	e.capLink("a1", "balanced", true)
	e.script(engine.ActionChallenge, engine.ActionChallenge, chalAllow)
	p, dev := e.startDirect(t, "a1")
	alt := e.getPow(t, p.boot.Alt, func(r *http.Request) { r.AddCookie(dev) })
	n := solve(t, e.cfg.TokenKey, alt.boot.T, e.now)
	res := e.verify(contract.PowVerifyPath, verifyBodyJSON(alt.boot.T, n, nil), dev)
	if !strings.HasPrefix(res.U, "https://shop.example.com/") || res.clr == nil {
		t.Fatalf("alt round: %q", res.U)
	}
}

// ---- 18.3: the interactive step after a solved PoW ----

// escalating scripts request ALLOW, sensor CHALLENGE (with EscalatedBy), challenge phase ALLOW.
func (e *capEnv) escalating(by string, withCDPPrior bool) {
	e.script(engine.ActionAllow, engine.ActionChallenge, chalAllow)
	inner := e.eng.fn
	e.eng.fn = func(rc *signal.RequestContext, p engine.Policy) engine.Decision {
		d := inner(rc, p)
		if rc.Phase == signal.PhaseSensor {
			d.EscalatedBy = by
			if withCDPPrior {
				d.Contributions = append(d.Contributions, engine.Contribution{SignalID: "l3.auto.cdp", Layer: signal.LayerBrowser, Score: 1, Confidence: 0.9, Weight: 3, Points: 2.7, Detail: "cdp"})
			}
		}
		return d
	}
}

func (e *capEnv) powVerifyAfterSensor(t *testing.T, slug string) verifyResult {
	t.Helper()
	pg, pp := e.toPow(t, slug, samplePayload(t))
	n := solve(t, e.cfg.TokenKey, pp.boot.T, e.now)
	return e.verify(contract.PowVerifyPath, verifyBodyJSON(pp.boot.T, n, nil), pg.dev)
}

func TestInteractiveStepAfterEscalatedPow(t *testing.T) {
	t.Run("escalated PoW leads to the puzzle without a provider", func(t *testing.T) {
		e := newCapEnv(t, "", nil)
		e.powLink("i1", "pow")
		e.escalating("l3.auto.cdp", false)
		res := e.powVerifyAfterSensor(t, "i1")
		if !strings.HasPrefix(res.U, contract.PuzzlePagePath+"?t=") || res.clr != nil {
			t.Fatalf("got %q", res.U)
		}
		ev := e.lastEvent(contract.PhaseChallenge)
		if ev.Outcome != contract.OutcomePuzzle || ev.Action != "CHALLENGE" || ev.InteractiveReason != "escalation" || ev.CaptchaProvider != "" {
			t.Fatalf("event %+v", ev)
		}
	})
	t.Run("with a provider the captcha page replaces the puzzle", func(t *testing.T) {
		e := newCapEnv(t, "turnstile", nil)
		e.powLink("i2", "pow")
		e.escalating("l3.auto.cdp", false)
		res := e.powVerifyAfterSensor(t, "i2")
		if !strings.HasPrefix(res.U, contract.CaptchaPagePath+"?t=") {
			t.Fatalf("got %q", res.U)
		}
		ev := e.lastEvent(contract.PhaseChallenge)
		if ev.Outcome != contract.OutcomePuzzle || ev.InteractiveReason != "escalation" || ev.CaptchaProvider != "turnstile" {
			t.Fatalf("event %+v", ev)
		}
		// the captcha ends the ladder: solved -> destination
		e.sv.pass("localhost", e.now)
		cp := e.getCap(t, res.U)
		out := e.verify(contract.CaptchaVerifyPath, capBody(cp.boot.T, "tok"), nil)
		if !strings.HasPrefix(out.U, "https://shop.example.com/") || out.clr == nil {
			t.Fatalf("captcha after PoW: %q", out.U)
		}
	})
	t.Run("useForInteractive=false keeps the built-in puzzle", func(t *testing.T) {
		e := newCapEnv(t, "turnstile", nil)
		e.setOrg("turnstile", 0.5, false)
		e.powLink("i3", "pow")
		e.escalating("l3.auto.cdp", false)
		if res := e.powVerifyAfterSensor(t, "i3"); !strings.HasPrefix(res.U, contract.PuzzlePagePath+"?t=") {
			t.Fatalf("got %q", res.U)
		}
	})
	t.Run("a prior l3.auto.cdp triggers it without EscalatedBy", func(t *testing.T) {
		e := newCapEnv(t, "", nil)
		e.powLink("i4", "pow")
		e.escalating("", true)
		if res := e.powVerifyAfterSensor(t, "i4"); !strings.HasPrefix(res.U, contract.PuzzlePagePath+"?t=") {
			t.Fatalf("got %q", res.U)
		}
	})
	t.Run("AB_ESCALATE_INTERACTIVE=0 allows", func(t *testing.T) {
		e := newCapEnv(t, "", func(c *configT) { c.Captcha.EscalateInteractive = false })
		e.powLink("i5", "pow")
		e.escalating("l3.auto.cdp", true)
		if res := e.powVerifyAfterSensor(t, "i5"); !strings.HasPrefix(res.U, "https://shop.example.com/") || res.clr == nil {
			t.Fatalf("got %q", res.U)
		}
	})
	t.Run("a still-ambiguous result after an escalated PoW also gets the step (fail-open is not a way through)", func(t *testing.T) {
		e := newCapEnv(t, "", nil)
		e.powLink("i10", "pow")
		e.escalating("l3.auto.cdp", false)
		inner := e.eng.fn
		e.eng.fn = func(rc *signal.RequestContext, p engine.Policy) engine.Decision {
			d := inner(rc, p)
			if rc.Phase == signal.PhaseChallenge {
				d.Action = engine.ActionChallenge
			}
			return d
		}
		res := e.powVerifyAfterSensor(t, "i10")
		if !strings.HasPrefix(res.U, contract.PuzzlePagePath+"?t=") || res.clr != nil {
			t.Fatalf("got %q", res.U)
		}
		if ev := e.lastEvent(contract.PhaseChallenge); ev.InteractiveReason != "escalation" || ev.Outcome != contract.OutcomePuzzle {
			t.Fatalf("event %+v", ev)
		}
	})
	t.Run("a still-ambiguous result without an escalation signal still fails open", func(t *testing.T) {
		e := newCapEnv(t, "", nil)
		e.powLink("i11", "pow")
		e.script(engine.ActionAllow, engine.ActionChallenge, func(*signal.RequestContext) engine.Action { return engine.ActionChallenge })
		if res := e.powVerifyAfterSensor(t, "i11"); !strings.HasPrefix(res.U, "https://shop.example.com/") || res.clr == nil {
			t.Fatalf("got %q", res.U)
		}
	})
	t.Run("no escalation signal allows", func(t *testing.T) {
		e := newCapEnv(t, "", nil)
		e.powLink("i6", "pow")
		e.script(engine.ActionAllow, engine.ActionChallenge, chalAllow)
		if res := e.powVerifyAfterSensor(t, "i6"); !strings.HasPrefix(res.U, "https://shop.example.com/") {
			t.Fatalf("got %q", res.U)
		}
	})
	t.Run("permissive never", func(t *testing.T) {
		e := newCapEnv(t, "", nil)
		l := baseLink("i7")
		l.Protection.Mode, l.Protection.ChallengeType, l.Protection.Sensor = "permissive", "pow", "always"
		e.putLink(l)
		e.escalating("l3.auto.cdp", true)
		if res := e.powVerifyAfterSensor(t, "i7"); !strings.HasPrefix(res.U, "https://shop.example.com/") {
			t.Fatalf("permissive got %q", res.U)
		}
	})
	t.Run("an interactive link also gets a captcha instead of the puzzle", func(t *testing.T) {
		e := newCapEnv(t, "hcaptcha", func(c *configT) { c.InteractiveEnabled = true })
		l := baseLink("i8")
		l.Protection.ChallengeType = "interactive"
		e.putLink(l)
		e.script(engine.ActionChallenge, engine.ActionChallenge, func(rc *signal.RequestContext) engine.Action {
			if rc.Attrs["captcha_status"] != "" {
				return engine.ActionAllow
			}
			return engine.ActionChallenge
		})
		res := e.powVerifyAfterSensor(t, "i8")
		if !strings.HasPrefix(res.U, contract.CaptchaPagePath+"?t=") {
			t.Fatalf("got %q", res.U)
		}
		if ev := e.lastEvent(contract.PhaseChallenge); ev.InteractiveReason != "link" || ev.CaptchaProvider != "hcaptcha" {
			t.Fatalf("event %+v", ev)
		}
	})
	t.Run("the accessible PoW round after the step does not escalate again", func(t *testing.T) {
		e := newCapEnv(t, "", nil)
		e.powLink("i9", "pow")
		e.escalating("l3.auto.cdp", true)
		res := e.powVerifyAfterSensor(t, "i9")
		zrec := e.get(res.U)
		var boot challenge.PuzzleBoot
		parseBoot(t, body(zrec), &boot)
		alt := e.getPow(t, boot.Alt)
		n := solve(t, e.cfg.TokenKey, alt.boot.T, e.now)
		out := e.verify(contract.PowVerifyPath, verifyBodyJSON(alt.boot.T, n, nil), nil)
		if !strings.HasPrefix(out.U, "https://shop.example.com/") || out.clr == nil {
			t.Fatalf("alt round after the step: %q", out.U)
		}
	})
}

func TestEscalatePowFailureStillDecoy(t *testing.T) {
	e := newCapEnv(t, "", nil)
	e.powLink("i10", "pow")
	e.escalating("l3.auto.cdp", true)
	pg, pp := e.toPow(t, "i10", samplePayload(t))
	bad := uint64(1)
	seed, _ := contract.DecodePowSeed(mustTicket(t, e.chalEnv, pp.boot.T).Seed)
	for contract.PowCheck(seed, bad, pp.boot.Bits) {
		bad++
	}
	if res := e.verify(contract.PowVerifyPath, verifyBodyJSON(pp.boot.T, bad, nil), pg.dev); !e.isDecoy(res.U) {
		t.Fatalf("%q", res.U)
	}
}

func TestPrependReason(t *testing.T) {
	got := prependReason([]string{"a", "b", "c"}, "x")
	if strings.Join(got, ",") != "x,a,b" {
		t.Fatal(got)
	}
	if got := prependReason(nil, "x"); len(got) != 1 || got[0] != "x" {
		t.Fatal(got)
	}
}
