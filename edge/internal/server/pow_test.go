package server

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"antibot/decision/engine"
	"antibot/decision/signal"
	"antibot/internal/contract"
)

func chalAllow(*signal.RequestContext) engine.Action { return engine.ActionAllow }

func TestPowE2ESensorEscalation(t *testing.T) {
	e := newChalEnv(t, nil)
	e.powLink("p1", "pow")
	e.script(engine.ActionChallenge, engine.ActionChallenge, chalAllow)
	pg, pp := e.toPow(t, "p1", samplePayload(t))

	// Exact CSP, neutral headers, accessible text.
	csp := pp.rec.Header().Get("Content-Security-Policy")
	nonce := nonceRe.FindStringSubmatch(pp.body)
	if nonce == nil || csp != contract.ChallengeCSP(nonce[1]) {
		t.Fatalf("csp %q", csp)
	}
	for _, want := range []string{`script-src 'nonce-`, "worker-src 'self'", "frame-ancestors 'none'", "style-src 'nonce-"} {
		if !strings.Contains(csp, want) {
			t.Errorf("csp lacks %s", want)
		}
	}
	if pp.rec.Header().Get("Cache-Control") != "no-store" || pp.rec.Header().Get("X-Robots-Tag") != "noindex" ||
		!strings.Contains(pp.body, "Checking your browser") || !strings.Contains(pp.body, `role="status"`) {
		t.Fatalf("headers/body: %v", pp.rec.Header())
	}
	if pp.boot.Alg != "sha256" || pp.boot.Bits < 6 || pp.boot.Bits > 8 || pp.boot.V != contract.PowVerifyPath ||
		pp.boot.W != "/__ab/c/b1a2c3.worker.js" || pp.boot.WSRI == "" || pp.boot.From != "" {
		t.Fatalf("boot %+v", pp.boot)
	}
	// The sensor-phase event escalated.
	sev := e.sink.all()
	var esc *contract.DecisionEvent
	for _, ev := range sev {
		if ev.Phase == contract.PhaseSensor {
			esc = ev
		}
	}
	if esc == nil || esc.Outcome != contract.OutcomePow || esc.Action != "CHALLENGE" || esc.EventType != contract.EventTypeDecision {
		t.Fatalf("sensor event %+v", esc)
	}
	if cookieOf(e.get("/__ab/c/p?t="+pp.boot.T), "__ab_clr") != nil {
		t.Fatal("page set clearance")
	}

	// Assets from the manifest.
	js := e.get("/__ab/c/b1a2c3.js")
	if js.Code != 200 || body(js) != testChalJS || js.Header().Get("ETag") == "" || !strings.HasPrefix(js.Header().Get("Content-Type"), "text/javascript") {
		t.Fatalf("js %d %v", js.Code, js.Header())
	}
	if rec := e.get("/__ab/c/b1a2c3.js", func(r *http.Request) { r.Header.Set("If-None-Match", js.Header().Get("ETag")) }); rec.Code != 304 {
		t.Fatalf("etag: %d", rec.Code)
	}
	wk := e.get("/__ab/c/b1a2c3.worker.js")
	if wk.Code != 200 || body(wk) != testChalWorker || wk.Header().Get("Content-Security-Policy") != contract.ChallengeWorkerCSP {
		t.Fatalf("worker %d %v", wk.Code, wk.Header())
	}
	if e.get("/__ab/c/other.js").Code != 404 || e.get("/__ab/c/b1a2c3.js.map").Code != 404 {
		t.Fatal("unknown asset served")
	}

	// Solve and verify.
	n := solve(t, e.cfg.TokenKey, pp.boot.T, e.now)
	body1 := verifyBodyJSON(pp.boot.T, n, map[string]any{"l6": map[string]any{"durMs": 700, "events": map[string]any{"n": 3, "trusted": 3}}})
	res := e.verify(contract.PowVerifyPath, body1, pg.dev)
	if res.rec.Code != 200 || !strings.HasPrefix(res.U, "https://shop.example.com/p?aff=123") || res.clr == nil {
		t.Fatalf("verify: %d %q clr=%v", res.rec.Code, res.U, res.clr)
	}
	rc := e.lastChal()
	if rc == nil || rc.Phase != signal.PhaseChallenge || rc.Attrs[signal.AttrPowStatus] != "solved" || rc.Attrs[signal.AttrPowAlg] != "sha256" ||
		rc.Attrs[signal.AttrPowBits] == "" || rc.Attrs[signal.AttrPowClientMs] != "640" || rc.Attrs[signal.AttrPowElapsedMs] == "" ||
		rc.Behavior == nil || rc.Behavior.DurMs != 700 || len(rc.Prior) == 0 || rc.Path != "/p1" {
		t.Fatalf("challenge rc: %+v attrs=%v", rc, rc.Attrs)
	}
	var ev *contract.DecisionEvent
	for _, x := range e.sink.all() {
		if x.Phase == contract.PhaseChallenge {
			ev = x
		}
	}
	if ev == nil || ev.EventType != contract.EventTypeChallengePass || ev.RequestID != esc.RequestID || ev.Action != "ALLOW" || !ev.IsHuman {
		t.Fatalf("challenge event %+v", ev)
	}
	// Single use.
	if again := e.verify(contract.PowVerifyPath, body1, pg.dev); !e.isDecoy(again.U) || again.clr != nil {
		t.Fatalf("replay: %q", again.U)
	}
	last := e.sink.last(t)
	if last.EventType != contract.EventTypeChallengeFail || last.Phase != contract.PhaseChallenge || last.RequestID != esc.RequestID {
		t.Fatalf("replay event %+v", last)
	}
	if e.lastChal().Attrs[signal.AttrPowStatus] != "failed" {
		t.Fatal("replay not failed")
	}
	// The clearance cookie is bound to the device cookie and accepted on the next request.
	rec := e.get("/p1", func(r *http.Request) { r.AddCookie(pg.dev); r.AddCookie(res.clr) })
	if rec.Code != http.StatusFound {
		t.Fatalf("clearance fast path: %d", rec.Code)
	}
}

func TestPowFailures(t *testing.T) {
	setup := func(t *testing.T) (*chalEnv, *page, powPage) {
		e := newChalEnv(t, nil)
		e.powLink("p2", "pow")
		e.script(engine.ActionChallenge, engine.ActionChallenge, chalAllow)
		pg, pp := e.toPow(t, "p2", samplePayload(t))
		return e, pg, pp
	}
	t.Run("wrong nonce", func(t *testing.T) {
		e, pg, pp := setup(t)
		good := solve(t, e.cfg.TokenKey, pp.boot.T, e.now)
		// With 6+ bits a neighbouring nonce is almost surely wrong; pick one that is.
		bad := good + 1
		seed, _ := contract.DecodePowSeed(mustTicket(t, e, pp.boot.T).Seed)
		for contract.PowCheck(seed, bad, pp.boot.Bits) {
			bad++
		}
		res := e.verify(contract.PowVerifyPath, verifyBodyJSON(pp.boot.T, bad, nil), pg.dev)
		if !e.isDecoy(res.U) || res.clr != nil {
			t.Fatalf("%q", res.U)
		}
		ev := e.sink.last(t)
		if ev.EventType != contract.EventTypeChallengeFail || ev.Outcome != contract.OutcomeDecoy || e.lastChal().Attrs[signal.AttrPowStatus] != "failed" {
			t.Fatalf("%+v", ev)
		}
	})
	t.Run("expired", func(t *testing.T) {
		e, pg, pp := setup(t)
		n := solve(t, e.cfg.TokenKey, pp.boot.T, e.now)
		e.advance(contract.PowTicketTTL + time.Second)
		res := e.verify(contract.PowVerifyPath, verifyBodyJSON(pp.boot.T, n, nil), pg.dev)
		if !e.isDecoy(res.U) || res.clr != nil || e.sink.last(t).EventType != contract.EventTypeChallengeFail {
			t.Fatalf("%q", res.U)
		}
	})
	t.Run("bad ticket signature", func(t *testing.T) {
		e, pg, pp := setup(t)
		n := solve(t, e.cfg.TokenKey, pp.boot.T, e.now)
		forged := pp.boot.T[:len(pp.boot.T)-2] + "AA"
		before := len(e.sink.all())
		res := e.verify(contract.PowVerifyPath, verifyBodyJSON(forged, n, nil), pg.dev)
		if !e.isDecoy(res.U) || len(e.sink.all()) != before {
			t.Fatalf("%q events %d->%d", res.U, before, len(e.sink.all()))
		}
		// The genuine ticket is untouched by the forged attempt.
		if ok := e.verify(contract.PowVerifyPath, verifyBodyJSON(pp.boot.T, n, nil), pg.dev); e.isDecoy(ok.U) {
			t.Fatal("forged attempt consumed the real ticket")
		}
	})
	t.Run("oversize body", func(t *testing.T) {
		e, pg, pp := setup(t)
		big := verifyBodyJSON(pp.boot.T, 1, map[string]any{"pad": strings.Repeat("x", contract.PowVerifyMaxBytes)})
		res := e.verify(contract.PowVerifyPath, big, pg.dev)
		if !e.isDecoy(res.U) {
			t.Fatalf("%q", res.U)
		}
		n := solve(t, e.cfg.TokenKey, pp.boot.T, e.now)
		if ok := e.verify(contract.PowVerifyPath, verifyBodyJSON(pp.boot.T, n, nil), pg.dev); e.isDecoy(ok.U) {
			t.Fatal("oversize attempt consumed the ticket")
		}
	})
	t.Run("schema", func(t *testing.T) {
		e, pg, pp := setup(t)
		for _, b := range []string{
			`{"v":1,"t":"` + pp.boot.T + `","n":"zz"}`,
			`{"v":1,"t":"` + pp.boot.T + `","n":"0011223344556677","ms":-4}`,
			`{"v":1,"t":"","n":"0011223344556677"}`,
		} {
			if res := e.verify(contract.PowVerifyPath, b, pg.dev); !e.isDecoy(res.U) {
				t.Errorf("%s -> %q", b, res.U)
			}
		}
	})
	t.Run("method and stale page", func(t *testing.T) {
		e, _, pp := setup(t)
		if rec := e.get(contract.PowVerifyPath); rec.Code != 405 {
			t.Fatalf("GET verify: %d", rec.Code)
		}
		if rec := e.get("/__ab/c/p?t=garbage"); rec.Code != 404 {
			t.Fatalf("garbage ticket page: %d", rec.Code)
		}
		e.advance(contract.PowTicketTTL + time.Second)
		if rec := e.get("/__ab/c/p?t=" + pp.boot.T); rec.Code != 404 {
			t.Fatalf("expired ticket page: %d", rec.Code)
		}
	})
}

func mustTicket(t testing.TB, e *chalEnv, ticket string) contract.PowTicket {
	t.Helper()
	tk, err := contract.VerifyPowTicket(e.cfg.TokenKey, ticket, e.now)
	if err != nil {
		t.Fatal(err)
	}
	return tk
}

func TestPowRequestPhaseEntry(t *testing.T) {
	e := newChalEnv(t, nil)
	l := baseLink("rq")
	l.Protection.ChallengeType, l.Protection.Sensor = "pow", "off"
	e.putLink(l)
	e.script(engine.ActionChallenge, engine.ActionAllow, chalAllow)
	rec := e.get("/rq")
	rb := body(rec)
	if rec.Code != 200 || !strings.Contains(rb, "Checking your browser") {
		t.Fatalf("expected PoW page: %d %s", rec.Code, rb)
	}
	dev := cookieOf(rec, "__ab_id")
	var boot struct{ T string }
	parseBoot(t, rb, &boot)
	ev := e.sink.last(t)
	if ev.Outcome != contract.OutcomePow || ev.Phase != contract.PhaseRequest || ev.Action != "CHALLENGE" {
		t.Fatalf("event %+v", ev)
	}
	n := solve(t, e.cfg.TokenKey, boot.T, e.now)
	res := e.verify(contract.PowVerifyPath, verifyBodyJSON(boot.T, n, nil), dev)
	if !strings.HasPrefix(res.U, "https://shop.example.com/") || res.clr == nil {
		t.Fatalf("verify %q", res.U)
	}
	last := e.sink.last(t)
	if last.Phase != contract.PhaseChallenge || last.RequestID != ev.RequestID || last.EventType != contract.EventTypeChallengePass || last.PowMS > 5000 {
		t.Fatalf("event %+v", last)
	}
	if rc := e.lastChal(); rc.Attrs["ja4"] != "" || len(rc.Prior) == 0 {
		t.Fatalf("prior %+v", rc.Prior)
	}
	// invisible still serves the M1 interstitial and M1 verify keeps working.
	l2 := baseLink("m1")
	l2.Protection.Sensor = "off"
	e.putLink(l2)
	rec = e.get("/m1")
	if rec.Code != 200 || !strings.Contains(body(rec), "/__ab/c/verify") {
		t.Fatalf("m1: %d", rec.Code)
	}
}

func TestPowArgon2id(t *testing.T) {
	e := newChalEnv(t, func(c *configT, _ *Options) { c.PowAlg = "argon2id" })
	e.powLink("ar", "pow")
	e.script(engine.ActionChallenge, engine.ActionChallenge, chalAllow)
	pg, pp := e.toPow(t, "ar", samplePayload(t))
	if pp.boot.Alg != "argon2id" || pp.boot.Bits < 2 || pp.boot.Bits > 3 {
		t.Fatalf("boot %+v", pp.boot)
	}
	n := solve(t, e.cfg.TokenKey, pp.boot.T, e.now)
	res := e.verify(contract.PowVerifyPath, verifyBodyJSON(pp.boot.T, n, nil), pg.dev)
	if e.isDecoy(res.U) || e.lastChal().Attrs[signal.AttrPowAlg] != "argon2id" {
		t.Fatalf("argon verify %q", res.U)
	}
}

func TestPowFailOpenWithoutChallengeBundle(t *testing.T) {
	e := newSensorEnv(t, func(c *configT, o *Options) { c.PowSHAMin, c.PowSHAMax = 6, 8 }) // v1 manifest, no challenge entry
	l := baseLink("nb")
	l.Protection.ChallengeType = "pow"
	e.putLink(l)
	e.phased(engine.ActionChallenge, engine.ActionChallenge)
	pg := e.loadPage(t, "/nb")
	res := e.collect(t, pg, samplePayload(t))
	if !strings.HasPrefix(res.U, "https://shop.example.com/") || res.clr == nil {
		t.Fatalf("expected ALLOW fail-open, got %q", res.U)
	}
	ev := e.sink.last(t)
	if ev.EventType != contract.EventTypeChallengePass || len(ev.Degraded) != 1 || ev.Degraded[0] != "challenge" {
		t.Fatalf("event %+v", ev)
	}
	// Request phase with sensor off: M1 interstitial, degraded.
	l.Protection.Sensor, l.Slug, l.ID = "off", "nb2", "link-nb2"
	e.putLink(l)
	rec := e.get("/nb2")
	if rec.Code != 200 || !strings.Contains(body(rec), "/__ab/c/verify") {
		t.Fatalf("expected M1 page: %d", rec.Code)
	}
	if ev := e.sink.last(t); len(ev.Degraded) != 1 || ev.Degraded[0] != "challenge" {
		t.Fatalf("degraded %+v", ev.Degraded)
	}
	// A direct hit on the PoW page route shows the neutral unavailable page (never a bypass).
	e2 := newChalEnv(t, nil)
	e2.powLink("x", "pow")
	e2.script(engine.ActionChallenge, engine.ActionChallenge, chalAllow)
	pg2, pp := e2.toPow(t, "x", samplePayload(t))
	_ = pg2
	if err := removeChallengeEntry(e2); err != nil {
		t.Fatal(err)
	}
	rec = e2.get("/__ab/c/p?t=" + pp.boot.T)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(body(rec), "temporarily unavailable") || rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("unavailable page: %d", rec.Code)
	}
}

func TestLadderTable(t *testing.T) {
	modes := []string{"strict", "balanced", "permissive"}
	types := []string{"none", "invisible", "pow", "interactive"}
	for _, mode := range modes {
		for _, ctype := range types {
			for _, flag := range []bool{false, true} {
				name := mode + "/" + ctype + "/" + map[bool]string{false: "off", true: "on"}[flag]
				t.Run(name, func(t *testing.T) {
					e := newChalEnv(t, func(c *configT, _ *Options) { c.InteractiveEnabled = flag })
					lad := contract.ResolveChallengeLadder(mode, ctype, flag)
					if got := e.h.ladderFor(engine.Policy{Mode: engine.Mode(mode), ChallengeType: engine.ChallengeType(ctype)}); got != lad {
						t.Fatalf("ladderFor %+v != %+v", got, lad)
					}
					l := baseLink("lt")
					l.Protection.Mode, l.Protection.ChallengeType = mode, ctype
					e.putLink(l)
					e.script(engine.ActionChallenge, engine.ActionChallenge, func(*signal.RequestContext) engine.Action { return engine.ActionChallenge })

					// Sensor phase: PoW URL for pow/interactive, ALLOW otherwise (permissive interactive degrades).
					wantPow := lad.Sensor == contract.StepPow && ctype != "none"
					var pg *page
					if ctype == "none" {
						// sensor off: request phase ALLOW, nothing to escalate.
						rec := e.get("/lt")
						if rec.Code != http.StatusFound {
							t.Fatalf("none: %d", rec.Code)
						}
						return
					}
					pg = e.loadPage(t, "/lt")
					res := e.collect(t, pg, samplePayload(t))
					isPow := strings.HasPrefix(res.U, contract.PowPagePath+"?t=")
					if isPow != wantPow {
						t.Fatalf("sensor phase: pow=%v want %v (%q)", isPow, wantPow, res.U)
					}
					if !isPow {
						if !strings.HasPrefix(res.U, "https://shop.example.com/") {
							t.Fatalf("expected fail-open ALLOW, got %q", res.U)
						}
						return
					}
					pp := e.getPow(t, res.U)
					n := solve(t, e.cfg.TokenKey, pp.boot.T, e.now)
					vr := e.verify(contract.PowVerifyPath, verifyBodyJSON(pp.boot.T, n, nil), pg.dev)
					// Challenge phase (still CHALLENGE): puzzle only for interactive + flag + not permissive, else ALLOW.
					wantPuzzle := lad.Challenge == contract.StepPuzzle
					isPuzzle := strings.HasPrefix(vr.U, contract.PuzzlePagePath+"?t=")
					if isPuzzle != wantPuzzle {
						t.Fatalf("challenge phase: puzzle=%v want %v (%q)", isPuzzle, wantPuzzle, vr.U)
					}
					if !isPuzzle && !strings.HasPrefix(vr.U, "https://shop.example.com/") {
						t.Fatalf("expected ALLOW, got %q", vr.U)
					}
					if mode == "permissive" && isPuzzle {
						t.Fatal("permissive got a puzzle")
					}
				})
			}
		}
	}
}

func TestLadderRequestPhaseTable(t *testing.T) {
	for _, mode := range []string{"strict", "balanced", "permissive"} {
		for _, ctype := range []string{"invisible", "pow", "interactive"} {
			t.Run(mode+"/"+ctype, func(t *testing.T) {
				e := newChalEnv(t, func(c *configT, _ *Options) { c.InteractiveEnabled = true })
				l := baseLink("rt")
				l.Protection.Mode, l.Protection.ChallengeType, l.Protection.Sensor = mode, ctype, "off"
				e.putLink(l)
				e.script(engine.ActionChallenge, engine.ActionAllow, chalAllow)
				rec := e.get("/rt")
				if rec.Code != 200 {
					t.Fatalf("%d", rec.Code)
				}
				rb := body(rec)
				isPow := strings.Contains(rb, "Checking your browser")
				want := contract.ResolveChallengeLadder(mode, ctype, true).Request == contract.StepPow
				if isPow != want {
					t.Fatalf("pow page=%v want %v", isPow, want)
				}
				if !isPow && !strings.Contains(rb, "/__ab/c/verify") {
					t.Fatal("expected M1 interstitial")
				}
			})
		}
	}
}
