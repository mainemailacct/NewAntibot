package server

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"antibot/decision/engine"
	"antibot/edge/internal/config"
	"antibot/edge/internal/wire"
	"antibot/internal/contract"
)

// browserHeaders makes a request look like a desktop Chrome navigation.
func browserHeaders(r *http.Request) {
	r.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36")
	r.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8")
	r.Header.Set("Accept-Language", "en-US,en;q=0.9")
	r.Header.Set("Accept-Encoding", "gzip, deflate, br")
	r.Header.Set("Sec-Fetch-Site", "none")
	r.Header.Set("Sec-Fetch-Mode", "navigate")
	r.Header.Set("Sec-Fetch-Dest", "document")
	r.Header.Set("Sec-Fetch-User", "?1")
	r.Header.Set("Upgrade-Insecure-Requests", "1")
	r.Header.Set("Sec-Ch-Ua", `"Chromium";v="130", "Google Chrome";v="130", "Not?A_Brand";v="99"`)
	r.Header.Set("Sec-Ch-Ua-Mobile", "?0")
	r.Header.Set("Sec-Ch-Ua-Platform", `"Windows"`)
}

// TestFullFlowAllM3Collectors drives request -> sensor -> PoW -> destination (-> beacon) through the real engine
// with the exact collector set the edge runs (wire.Build: the M1/M2 collectors plus the six M3 collectors).
func TestFullFlowAllM3Collectors(t *testing.T) {
	e := newChalEnv(t, func(c *config.Config, o *Options) { c.DecoyGenerated = true })
	wired, err := wire.Build(context.Background(), wire.Deps{Redis: e.rdb, DataDir: t.TempDir(), Refresh: -1, BotAuthNoFetch: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(wired.Close)
	eng, err := engine.NewWithOptions(engine.Config{
		CollectorTimeout: 200 * time.Millisecond, SensorCollectorTimeout: 200 * time.Millisecond, Version: "edge-m3-test",
	}, wired.Enricher, nil, wired.Collectors...)
	if err != nil {
		t.Fatal(err)
	}
	e.useReal(eng)
	e.h.keyObs, e.h.nav, e.h.observer = wired.KeyObserver, wired.Nav, wired.Observer

	l := baseLink("full")
	l.Protection.ChallengeType = "pow"
	l.Tracking = &contract.Tracking{ClickID: true, Beacon: true}
	// A synthetic httptest request contradicts a recorded browser payload in several M1/M2 ways (plaintext transport, header
	// order, WebRTC, language): disable exactly those so the test exercises the M3 collectors and the ladder, not the fixtures.
	l.Protection.Overrides = &contract.Overrides{Disabled: []string{
		"l1.tls.plaintext", "l2.headers.order_mismatch", "l2.subres.script_missing", "l4.webrtc.ip_mismatch",
		"l5.lang.header_mismatch", "l5.ua.js_mismatch",
	}}
	e.putLink(l)

	pg := e.loadPage(t, "/full", browserHeaders)
	if len(hpTokens(pg.body)) == 0 {
		t.Fatal("no honeypot anchor on the sensor page")
	}
	// A sensor payload with cdp set: the escalation floor sends the visitor through the PoW page.
	res := e.collect(t, pg, cdpPayload(t), browserHeaders)
	if !strings.HasPrefix(res.U, contract.PowPagePath+"?t=") {
		t.Fatalf("expected the PoW URL, got %q; event %+v", res.U, e.sink.last(t))
	}
	sev := e.sink.last(t)
	if sev.Phase != contract.PhaseSensor || sev.Action != "CHALLENGE" || sev.Outcome != contract.OutcomePow {
		t.Fatalf("sensor event %+v", sev)
	}
	foundCDP := false
	for _, s := range sev.Signals {
		foundCDP = foundCDP || s.ID == "l3.auto.cdp"
	}
	if !foundCDP {
		t.Fatalf("l3.auto.cdp missing from %+v", sev.Signals)
	}
	pp := e.getPow(t, res.U, func(r *http.Request) { r.AddCookie(pg.dev); browserHeaders(r) })
	if len(hpTokens(pp.body)) != 2 {
		t.Fatal("PoW page without honeypot anchors")
	}
	n := solve(t, e.cfg.TokenKey, pp.boot.T, e.now)
	out := e.verify(contract.PowVerifyPath, verifyBodyJSON(pp.boot.T, n, map[string]any{
		"l6": map[string]any{"durMs": 800, "events": map[string]any{"n": 6, "trusted": 6}},
	}), pg.dev)
	if !strings.HasPrefix(out.U, "https://shop.example.com/p?aff=123") || out.clr == nil {
		t.Fatalf("destination expected, got %q", out.U)
	}
	cid := mustCID(t, out.U)
	rid, err := contract.VerifyCID(e.cfg.TokenKey, cid)
	if err != nil || e.sink.last(t).Phase != contract.PhaseChallenge || e.sink.last(t).RequestID != rid {
		t.Fatalf("challenge event %+v (rid %s)", e.sink.last(t), rid)
	}
	// Every phase shows up in the dev decisions ring.
	phases := map[string]bool{}
	for _, d := range e.h.ring.recent("full", 50) {
		phases[d.Phase] = true
	}
	for _, p := range []string{contract.PhaseRequest, contract.PhaseSensor, contract.PhaseChallenge} {
		if !phases[p] {
			t.Fatalf("phase %s missing from the dev ring: %v", p, phases)
		}
	}
	// The landing beacon of the click closes the loop (post-hoc, behaviour only).
	u, _ := url.Parse(out.U)
	rec := e.post(contract.BeaconCollectPath, `{"v":1,"cid":"`+cid+`","l6":{"durMs":1500,"events":{"n":2,"trusted":2}},"nav":{"views":1,"dwellMs":3000,"visible":true}}`,
		func(r *http.Request) { r.Header.Set("Origin", "https://"+u.Hostname()) })
	if rec.Code != 204 {
		t.Fatalf("beacon %d", rec.Code)
	}
	bev := e.sink.last(t)
	if bev.EventType != contract.EventTypeBehavior || bev.Phase != contract.PhaseBeacon || bev.RequestID != rid {
		t.Fatalf("beacon event %+v", bev)
	}
}
