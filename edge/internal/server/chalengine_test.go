package server

import (
	"context"
	"strings"
	"testing"

	"antibot/decision/engine"
	"antibot/decision/signal"
	"antibot/internal/contract"
)

// stubCollector is a configurable inline collector for real-engine tests.
type stubCollector struct {
	name   string
	layer  signal.Layer
	phases []signal.Phase
	defs   []signal.Def
	fn     func(rc *signal.RequestContext) []signal.Signal
}

func (s *stubCollector) Name() string           { return s.name }
func (s *stubCollector) Layer() signal.Layer    { return s.layer }
func (s *stubCollector) Defs() []signal.Def     { return s.defs }
func (s *stubCollector) Phases() []signal.Phase { return s.phases }
func (s *stubCollector) Inline() bool           { return true }
func (s *stubCollector) Collect(_ context.Context, rc *signal.RequestContext) ([]signal.Signal, error) {
	return s.fn(rc), nil
}

// realEngine builds the real decision engine with stub collectors: a request-phase
// base risk of 50 (balanced: CHALLENGE) and stand-ins for l7challenge / l6behavior.
func realEngine(t *testing.T) engine.Engine {
	t.Helper()
	base := &stubCollector{name: "stub-base", layer: signal.LayerNetwork, phases: []signal.Phase{signal.PhaseRequest},
		defs: []signal.Def{{ID: "l1.stub.base", Layer: signal.LayerNetwork, DefaultWeight: 3, Category: signal.CatProxy}},
		fn: func(rc *signal.RequestContext) []signal.Signal {
			rc.Enrich.Device.Browser = "Chrome" // stands in for the enricher
			return []signal.Signal{{ID: "l1.stub.base", Layer: signal.LayerNetwork, Score: 1, Confidence: 1}}
		}}
	l7 := &stubCollector{name: "stub-l7", layer: signal.LayerChallenge, phases: []signal.Phase{signal.PhaseSensor, signal.PhaseChallenge},
		defs: []signal.Def{
			{ID: "l7.pow.failed", Layer: signal.LayerChallenge, DefaultWeight: 3, Category: signal.CatAutomationTool},
			{ID: "l7.stub.human", Layer: signal.LayerChallenge, DefaultWeight: -2, Category: signal.CatNone},
			{ID: "l7.key.invalid", Layer: signal.LayerChallenge, DefaultWeight: 0, Category: signal.CatAutomationTool, Veto: signal.VetoBot},
		},
		fn: func(rc *signal.RequestContext) []signal.Signal {
			var out []signal.Signal
			switch rc.Attrs[signal.AttrPowStatus] {
			case signal.PowFailed:
				out = append(out, signal.Signal{ID: "l7.pow.failed", Layer: signal.LayerChallenge, Score: 1, Confidence: 1})
			case signal.PowSolved:
				out = append(out, signal.Signal{ID: "l7.stub.human", Layer: signal.LayerChallenge, Score: 1, Confidence: 1})
			}
			if rc.Attrs[signal.AttrKeyStatus] == signal.KeyInvalid {
				out = append(out, signal.Signal{ID: "l7.key.invalid", Layer: signal.LayerChallenge, Score: 1, Confidence: 1, Veto: signal.VetoBot})
			}
			return out
		}}
	eng, err := engine.New(engine.Config{CollectorTimeout: 2e9, SensorCollectorTimeout: 2e9}, nil, base, l7)
	if err != nil {
		t.Fatal(err)
	}
	return eng
}

func TestE2ERealEngine(t *testing.T) {
	e := newChalEnv(t, nil)
	e.useReal(realEngine(t))
	e.powLink("re", "pow")

	// request -> sensor page -> collect (CHALLENGE) -> PoW page -> solve -> verify -> destination + clearance.
	pg, pp := e.toPow(t, "re", samplePayload(t))
	n := solve(t, e.cfg.TokenKey, pp.boot.T, e.now)
	res := e.verify(contract.PowVerifyPath, verifyBodyJSON(pp.boot.T, n, nil), pg.dev)
	if !strings.HasPrefix(res.U, "https://shop.example.com/p?aff=123") || res.clr == nil {
		t.Fatalf("pass: %q", res.U)
	}
	ev := e.sink.last(t)
	if ev.Phase != contract.PhaseChallenge || ev.EventType != contract.EventTypeChallengePass || ev.Risk >= 45 {
		t.Fatalf("event %+v", ev)
	}
	if ev.PowMS > 5000 {
		t.Fatalf("pow_ms %d", ev.PowMS)
	}
	// Wrong nonce on a fresh round: l7.pow.failed shows in the event signals, decoy served.
	pg2, pp2 := e.toPow(t, "re", samplePayload(t))
	seed, _ := contract.DecodePowSeed(mustTicket(t, e, pp2.boot.T).Seed)
	bad := uint64(1)
	for contract.PowCheck(seed, bad, pp2.boot.Bits) {
		bad++
	}
	res = e.verify(contract.PowVerifyPath, verifyBodyJSON(pp2.boot.T, bad, nil), pg2.dev)
	if !e.isDecoy(res.U) || res.clr != nil {
		t.Fatalf("fail: %q", res.U)
	}
	ev = e.sink.last(t)
	found := false
	for _, s := range ev.Signals {
		found = found || s.ID == "l7.pow.failed"
	}
	if ev.EventType != contract.EventTypeChallengeFail || !found {
		t.Fatalf("fail event %+v", ev)
	}
}

func TestDeviceKeyVerification(t *testing.T) {
	e := newChalEnv(t, nil)
	e.useReal(realEngine(t))
	e.powLink("dk", "pow")
	k := newTestKey(t)

	// Valid proof: attrs ok, kid in sensor and challenge events, KeyObserver called after both decisions.
	pg := e.loadPage(t, "/dk")
	tid := e.tid(t, pg.ticket)
	payload := withKeyAndL6(t, samplePayload(t), k.proof(t, tid), map[string]any{"durMs": 400, "events": map[string]any{"n": 2, "trusted": 2}})
	res := e.collect(t, pg, payload)
	if !strings.HasPrefix(res.U, contract.PowPagePath) {
		t.Fatalf("collect %q", res.U)
	}
	src := e.sensorRC()
	if src.Attrs[signal.AttrKeyStatus] != "ok" || src.Attrs[signal.AttrKid] != contract.Kid(k.jwk) || src.Behavior == nil || src.Behavior.DurMs != 400 {
		t.Fatalf("sensor attrs=%v behavior=%+v", src.Attrs, src.Behavior)
	}
	pp := e.getPow(t, res.U)
	n := solve(t, e.cfg.TokenKey, pp.boot.T, e.now)
	vr := e.verify(contract.PowVerifyPath, verifyBodyJSON(pp.boot.T, n, nil), pg.dev)
	if e.isDecoy(vr.U) {
		t.Fatalf("verify %q", vr.U)
	}
	for _, ev := range e.eventsFor(e.sink.all()[0].RequestID) {
		if ev.Phase != contract.PhaseRequest && ev.Kid != contract.Kid(k.jwk) {
			t.Errorf("event %s/%s lacks kid: %q", ev.Phase, ev.EventType, ev.Kid)
		}
	}
	if c := e.lastChal(); c.Attrs[signal.AttrKeyStatus] != "ok" || c.Attrs[signal.AttrKid] != contract.Kid(k.jwk) {
		t.Fatalf("challenge attrs %v", c.Attrs)
	}
	eventually(t, func() bool { return len(e.kobs.all()) == 2 })
	calls := e.kobs.all()
	for _, c := range calls {
		if c[0] != contract.Kid(k.jwk) || c[2] != "chrome" {
			t.Fatalf("observer call %v", c)
		}
	}
	if calls[1][3] != VerdictHuman && calls[0][3] != VerdictHuman {
		t.Fatalf("verdicts %v", calls)
	}

	// Signature over another tid: invalid, no kid, VetoBot -> decoy, observer not called.
	before := len(e.kobs.all())
	pg = e.loadPage(t, "/dk")
	forged := withKeyAndL6(t, samplePayload(t), k.proof(t, "some-other-tid"), nil)
	res = e.collect(t, pg, forged)
	if !e.isDecoy(res.U) {
		t.Fatalf("invalid key not decoyed: %q", res.U)
	}
	if rc := e.sensorRC(); rc.Attrs[signal.AttrKeyStatus] != "invalid" || rc.Attrs[signal.AttrKid] != "" {
		t.Fatalf("attrs %v", rc.Attrs)
	}
	if ev := e.sink.last(t); ev.Kid != "" {
		t.Fatalf("kid on invalid proof: %q", ev.Kid)
	}
	// Absent key: neutral.
	pg = e.loadPage(t, "/dk")
	e.collect(t, pg, samplePayload(t))
	if rc := e.sensorRC(); rc.Attrs[signal.AttrKeyStatus] != "absent" {
		t.Fatalf("absent attrs %v", rc.Attrs)
	}
	if len(e.kobs.all()) != before {
		t.Fatal("observer called without a verified key")
	}
}

func TestOversizedBehaviorRejected(t *testing.T) {
	e := newChalEnv(t, nil)
	e.powLink("ob", "pow")
	e.script(engine.ActionAllow, engine.ActionAllow, chalAllow)
	pg := e.loadPage(t, "/ob")
	types := make([]string, 40)
	for i := range types {
		types[i] = "pointermove"
	}
	res := e.collect(t, pg, withKeyAndL6(t, samplePayload(t), nil, map[string]any{"events": map[string]any{"n": 1, "types": types}}))
	if !e.isDecoy(res.U) {
		t.Fatalf("oversized l6 accepted: %q", res.U)
	}
}
