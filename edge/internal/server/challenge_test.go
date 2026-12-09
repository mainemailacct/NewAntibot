package server

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"antibot/decision/engine"
	"antibot/decision/signal"
	"antibot/edge/internal/wire"
	"antibot/internal/contract"
)

var tokRe = regexp.MustCompile(`var t="([^"]+)"`)

func challengeEnv(t *testing.T) *env {
	e := newEnv(t, nil)
	e.putLink(baseLink("ch"))
	e.eng.fn = func(rc *signal.RequestContext, p engine.Policy) engine.Decision {
		if rc.Attrs["clearance"] == "valid" {
			return engine.Decision{Action: engine.ActionAllow}
		}
		return engine.Decision{Action: engine.ActionChallenge, ChallengeType: engine.ChallengeInvisible, Risk: 50}
	}
	return e
}

func getToken(t *testing.T, e *env, mut ...func(*http.Request)) string {
	t.Helper()
	r := e.get("/ch?utm=1", mut...)
	if r.Code != 200 {
		t.Fatalf("challenge status %d", r.Code)
	}
	m := tokRe.FindStringSubmatch(body(r))
	if m == nil {
		t.Fatalf("no token in %s", body(r))
	}
	return m[1]
}

func verify(e *env, tok string, mut ...func(*http.Request)) (string, *http.Cookie) {
	b, _ := json.Marshal(map[string]any{"t": tok, "q": "utm=1&aff=9", "w": map[string]any{"iw": 1280, "ih": 720, "tz": "Europe/Zurich"}})
	r := e.post("/__ab/c/verify", string(b), mut...)
	var out struct{ U string }
	_ = json.Unmarshal([]byte(body(r)), &out)
	e.lastDev = cookieOf(r, "__ab_id")
	return out.U, cookieOf(r, "__ab_clr")
}

func TestInterstitialShape(t *testing.T) {
	e := challengeEnv(t)
	r := e.get("/ch")
	b := body(r)
	csp := r.Header().Get("Content-Security-Policy")
	nonce := regexp.MustCompile(`'nonce-([^']+)'`).FindStringSubmatch(csp)
	if r.Code != 200 || nonce == nil || !strings.Contains(b, `nonce="`+nonce[1]+`"`) {
		t.Fatalf("csp/nonce: %q", csp)
	}
	if !strings.Contains(csp, "default-src 'none'") || strings.Contains(csp, "unsafe") {
		t.Fatal(csp)
	}
	if strings.Contains(b, "http://") || strings.Contains(b, "https://") || strings.Contains(b, "<noscript") || len(b) > 1200 {
		t.Fatalf("interstitial not tiny/neutral: %d bytes", len(b))
	}
	if r.Header().Get("Cache-Control") != "no-store" || cookieOf(r, "__ab_id") == nil {
		t.Fatal("headers")
	}
	if ev := e.sink.last(t); ev.Action != "CHALLENGE" || ev.Outcome != "challenge" || ev.ChallengeType != "invisible" {
		t.Fatalf("%+v", ev)
	}
}

func TestFullChallengeFlow(t *testing.T) {
	e := challengeEnv(t)
	tok := getToken(t, e)
	dest, clr := verify(e, tok)
	if dest != "https://shop.example.com/p?aff=123&utm=1" {
		t.Fatalf("dest %q", dest)
	}
	if clr == nil || !clr.HttpOnly || !clr.Secure || clr.MaxAge != 1800 {
		t.Fatalf("clearance cookie %+v", clr)
	}
	ev := e.sink.last(t)
	if ev.EventType != "challenge_pass" || !ev.IsHuman || ev.Outcome != "destination" || ev.LinkID != "link-ch" {
		t.Fatalf("%+v", ev)
	}
	eventually(t, func() bool { v, _ := e.mr.Get(contract.ClicksKey("link-ch")); return v == "1" })
	// Next GET carries the clearance and the engine sees it.
	dev := e.lastDev
	r := e.get("/ch", func(r *http.Request) { r.AddCookie(clr); r.AddCookie(dev) })
	if r.Code != 302 || e.eng.last().Attrs["clearance"] != "valid" {
		t.Fatalf("status %d attrs %v", r.Code, e.eng.last().Attrs)
	}
	// Clearance from another IP is invalid.
	e.get("/ch", func(r *http.Request) { r.AddCookie(clr); r.AddCookie(dev); r.RemoteAddr = "198.51.100.8:1" })
	if e.eng.last().Attrs["clearance"] != "invalid" {
		t.Fatal("clearance accepted from other IP")
	}
	// Clearance without (or with a different) device cookie is invalid (v2 binds did).
	e.get("/ch", func(r *http.Request) { r.AddCookie(clr) })
	if e.eng.last().Attrs["clearance"] != "invalid" {
		t.Fatal("clearance accepted without device cookie")
	}
	// M1-format clearance cookies are invalid, never a crash.
	old := signer{key: e.cfg.TokenKey}.sign("clr", []byte(`{"iph":"x","exp":99999999999}`))
	e.get("/ch", func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "__ab_clr", Value: old}); r.AddCookie(dev) })
	if e.eng.last().Attrs["clearance"] != "invalid" {
		t.Fatal("clearance accepted from other IP")
	}
	// Expired clearance.
	e.advance(31 * time.Minute)
	e.get("/ch", func(r *http.Request) { r.AddCookie(clr); r.AddCookie(dev) })
	if e.eng.last().Attrs["clearance"] != "invalid" {
		t.Fatal("expired clearance accepted")
	}
	// Tampered clearance.
	e.get("/ch", func(r *http.Request) {
		r.AddCookie(&http.Cookie{Name: "__ab_clr", Value: clr.Value + "x"})
		r.AddCookie(dev)
	})
	if e.eng.last().Attrs["clearance"] != "invalid" {
		t.Fatal("tampered clearance accepted")
	}
	// No cookie: empty.
	e.get("/ch")
	if e.eng.last().Attrs["clearance"] != "" {
		t.Fatal("expected empty clearance")
	}
}

func assertFail(t *testing.T, e *env, dest string, clr *http.Cookie) {
	t.Helper()
	if dest != "https://decoy.example/" || clr != nil {
		t.Fatalf("expected decoy and no clearance, got %q %v", dest, clr)
	}
	if ev := e.sink.last(t); ev.EventType != "challenge_fail" || ev.IsHuman || ev.Action != "DECEIVE" {
		t.Fatalf("%+v", ev)
	}
}

func TestChallengeReplay(t *testing.T) {
	e := challengeEnv(t)
	tok := getToken(t, e)
	if d, _ := verify(e, tok); !strings.HasPrefix(d, "https://shop") {
		t.Fatal(d)
	}
	d, c := verify(e, tok)
	assertFail(t, e, d, c)
}

func TestChallengeExpired(t *testing.T) {
	e := challengeEnv(t)
	tok := getToken(t, e)
	e.advance(61 * time.Second)
	d, c := verify(e, tok)
	assertFail(t, e, d, c)
}

func TestChallengeWrongIP(t *testing.T) {
	e := challengeEnv(t)
	tok := getToken(t, e)
	d, c := verify(e, tok, func(r *http.Request) { r.RemoteAddr = "198.51.100.200:1" })
	assertFail(t, e, d, c)
	// The nonce must not be burned by the failed attempt: the right IP still passes.
	if d, _ := verify(e, tok); !strings.HasPrefix(d, "https://shop") {
		t.Fatalf("legit verify after wrong-IP attempt: %q", d)
	}
}

func TestChallengeBadTokens(t *testing.T) {
	e := challengeEnv(t)
	tok := getToken(t, e)
	for name, bad := range map[string]string{
		"empty": "", "garbage": "abc", "tampered": tok[:len(tok)-2] + "AA", "no-sig": strings.Split(tok, ".")[0] + ".",
	} {
		if d, c := verify(e, bad); d != "https://decoy.example/" || c != nil {
			t.Errorf("%s accepted: %q", name, d)
		}
	}
	// A device cookie value must never validate as a challenge token (domain separation).
	if d, _ := verify(e, e.h.sig.newDeviceID()); d != "https://decoy.example/" {
		t.Error("cross-kind token accepted")
	}
	// Wrong key.
	other := signer{key: []byte("another-key-another-key")}
	forged, _ := other.newChallenge("r", "link-ch", "x", e.now)
	if d, _ := verify(e, forged); d != "https://decoy.example/" {
		t.Error("forged token accepted")
	}
}

func TestChallengeRequiresActiveLinkAndWindow(t *testing.T) {
	e := challengeEnv(t)
	tok := getToken(t, e)
	// Missing window metrics -> fail (and the nonce is not consumed).
	r := e.post("/__ab/c/verify", `{"t":"`+tok+`"}`)
	if !strings.Contains(body(r), "decoy.example") {
		t.Fatal(body(r))
	}
	// Pause the link.
	l := baseLink("ch")
	l.Status = "paused"
	e.putLink(l)
	time.Sleep(5 * time.Millisecond)
	d, c := verify(e, tok)
	assertFail(t, e, d, c)
	// Unknown link id.
	e.mr.Del(contract.LinkIDKey("link-ch"))
	d, c = verify(e, tok)
	assertFail(t, e, d, c)
}

func TestVerifyMethodAndBodyLimits(t *testing.T) {
	e := challengeEnv(t)
	if r := e.get("/__ab/c/verify"); r.Code != 405 {
		t.Fatal(r.Code)
	}
	r := e.post("/__ab/c/verify", strings.Repeat("x", 100000))
	if r.Code != 200 || !strings.Contains(body(r), "decoy.example") {
		t.Fatal(r.Code)
	}
}

func TestClearanceCollector(t *testing.T) {
	c := wire.NewClearanceCollector()
	defs := c.Defs()
	if len(defs) != 1 || defs[0].ID != "l7.token.clearance" || defs[0].DefaultWeight != -3.0 || defs[0].Layer != signal.LayerChallenge {
		t.Fatalf("%+v", defs)
	}
	rc := &signal.RequestContext{Attrs: map[string]string{"clearance": "valid"}}
	sigs, err := c.Collect(t.Context(), rc)
	if err != nil || len(sigs) != 1 || sigs[0].ID != "l7.token.clearance" {
		t.Fatalf("%v %v", sigs, err)
	}
	for _, v := range []string{"invalid", ""} {
		rc.Attrs["clearance"] = v
		if sigs, _ := c.Collect(t.Context(), rc); len(sigs) != 0 {
			t.Fatalf("signal for %q", v)
		}
	}
}
