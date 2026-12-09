package engine_test

import (
	"context"
	"fmt"
	"math"
	"math/rand"
	"net/netip"
	"testing"

	"antibot/decision/engine"
	"antibot/decision/engine/enginetest"
	"antibot/decision/signal"
)

func phased(name string, ph signal.Phase, defs []signal.Def, sigs ...signal.Signal) signal.Collector {
	f := &enginetest.FakeCollector{CName: name, CLayer: 3, CDefs: defs, Signals: sigs}
	if len(defs) > 0 {
		f.CLayer = defs[0].Layer
	}
	return enginetest.PhasedFake{FakeCollector: f, PhaseList: []signal.Phase{ph}}
}

func TestPhaseCollectorSelection(t *testing.T) {
	req := fc("req", []signal.Def{def("l1.a.x", 1, 1, signal.CatProxy)}, sig("l1.a.x", 1, 1))
	both := enginetest.PhasedFake{
		FakeCollector: fc("both", []signal.Def{def("l2.a.y", 2, 1, signal.CatProxy)}, sig("l2.a.y", 1, 1)),
		PhaseList:     []signal.Phase{signal.PhaseRequest, signal.PhaseSensor},
	}
	sen := phased("sen", signal.PhaseSensor, []signal.Def{def("l3.a.z", 3, 1, signal.CatProxy)}, sig("l3.a.z", 1, 1))
	e := mustNew(t, engine.Config{}, nil, req, both, sen)

	r := rc()
	d := e.Decide(context.Background(), r, engine.Policy{})
	if d.Phase != signal.PhaseRequest || d.LayerTotals[3] != 0 || d.LayerTotals[1] == 0 || d.LayerTotals[2] == 0 {
		t.Fatalf("request phase: %+v", d)
	}
	r = rc()
	r.Phase = signal.PhaseRequest
	if d2 := e.Decide(context.Background(), r, engine.Policy{}); d2.Risk != d.Risk {
		t.Fatal("explicit request phase differs from empty phase")
	}
	r = rc()
	r.Phase = signal.PhaseSensor
	d = e.Decide(context.Background(), r, engine.Policy{})
	if d.Phase != signal.PhaseSensor || d.LayerTotals[1] != 0 || d.LayerTotals[2] == 0 || d.LayerTotals[3] == 0 {
		t.Fatalf("sensor phase: %+v", d)
	}
	if req.Calls() != 2 || sen.(enginetest.PhasedFake).Calls() != 1 {
		t.Fatalf("calls req=%d sen=%d", req.Calls(), sen.(enginetest.PhasedFake).Calls())
	}
}

func TestSensorPhaseWhitelistRechecked(t *testing.T) {
	sen := phased("sen", signal.PhaseSensor, []signal.Def{def("l3.a.z", 3, 1, signal.CatProxy)}, sig("l3.a.z", 1, 1))
	wl := enginetest.StaticWhitelist{}
	_ = wl
	e := mustNew(t, engine.Config{Whitelist: allowAll{}}, nil, sen)
	r := rc()
	r.Phase = signal.PhaseSensor
	d := e.Decide(context.Background(), r, engine.Policy{})
	if d.Action != engine.ActionWhitelist || d.Phase != signal.PhaseSensor || len(d.Contributions) != 0 {
		t.Fatalf("%+v", d)
	}
	if sen.(enginetest.PhasedFake).Calls() != 0 {
		t.Fatal("collector ran for whitelisted request")
	}
}

type allowAll struct{}

func (allowAll) Contains(string, netip.Addr) bool { return true }

func TestSensorPhaseVetoAndPriorVeto(t *testing.T) {
	bad := signal.Signal{ID: "l1.a.x", Score: 1, Confidence: 1, Veto: signal.VetoBot}
	sen := phased("sen", signal.PhaseSensor, []signal.Def{def("l3.a.z", 3, 1, signal.CatProxy)})
	e := mustNew(t, engine.Config{Registry: regWith(def("l1.a.x", 1, 1, signal.CatProxy))}, nil, sen)
	r := rc()
	r.Phase = signal.PhaseSensor
	r.Prior = []signal.Signal{bad}
	d := e.Decide(context.Background(), r, engine.Policy{})
	if d.Action != engine.ActionDeceive || d.VetoedBy != "l1.a.x" {
		t.Fatalf("%+v", d)
	}
	if len(d.Contributions) != 1 || len(d.Reasons) != 1 || d.Features["l1.a.x"] != 1 {
		t.Fatalf("prior not reflected: %+v", d)
	}
}

func regWith(defs ...signal.Def) *signal.Registry {
	r := signal.NewRegistry()
	if err := r.Register(defs...); err != nil {
		panic(err)
	}
	return r
}

// Property (a): with no new sensor signals the sensor-phase decision has the
// same risk, log-odds and layer totals as phase 1 for the same signals.
func TestPropertySensorEqualsPhase1WhenNoSensorSignals(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	for iter := 0; iter < 200; iter++ {
		var cols []signal.Collector
		n := 1 + rng.Intn(8)
		for i := 0; i < n; i++ {
			l := signal.Layer(1 + rng.Intn(2))
			id := fmt.Sprintf("l%d.p.s%d", l, i)
			w := rng.Float64()*6 - 1.5
			cols = append(cols, fc(fmt.Sprintf("c%d", i), []signal.Def{def(id, l, w, signal.CatProxy)}, sig(id, rng.Float64(), rng.Float64())))
		}
		cols = append(cols, phased("sensor-silent", signal.PhaseSensor, []signal.Def{def("l3.p.none", 3, 2, signal.CatProxy)}))
		e := mustNew(t, engine.Config{}, nil, cols...)
		p := engine.Policy{Mode: engine.ModeBalanced}
		d1 := e.Decide(context.Background(), rc(), p)

		// Replay the phase-1 signals.
		var prior []signal.Signal
		for _, c := range cols[:n] {
			s, _ := c.Collect(context.Background(), rc())
			prior = append(prior, s...)
		}
		r := rc()
		r.Phase, r.Prior = signal.PhaseSensor, prior
		d2 := e.Decide(context.Background(), r, p)
		if d1.Risk != d2.Risk || d1.LogOdds != d2.LogOdds || d1.Action != d2.Action || len(d1.Contributions) != len(d2.Contributions) {
			t.Fatalf("iter %d: phase1 %v/%v vs sensor %v/%v", iter, d1.Risk, d1.Action, d2.Risk, d2.Action)
		}
		for l, v := range d1.LayerTotals {
			if d2.LayerTotals[l] != v {
				t.Fatalf("iter %d layer %d: %v vs %v", iter, l, v, d2.LayerTotals[l])
			}
		}
	}
}

// Property (b): layer caps apply to prior + new signals of the same layer.
func TestPropertyLayerCapsAcrossPriorAndNew(t *testing.T) {
	rng := rand.New(rand.NewSource(11))
	for iter := 0; iter < 200; iter++ {
		var defs []signal.Def
		var prior []signal.Signal
		var newSigs []signal.Signal
		nPrior, nNew := 1+rng.Intn(4), 1+rng.Intn(4)
		for i := 0; i < nPrior+nNew; i++ {
			id := fmt.Sprintf("l3.cap.s%d", i)
			defs = append(defs, def(id, 3, 0.5+rng.Float64()*3, signal.CatProxy))
			s := sig(id, 0.3+rng.Float64()*0.7, 1)
			if i < nPrior {
				prior = append(prior, s)
			} else {
				newSigs = append(newSigs, s)
			}
		}
		e := mustNew(t, engine.Config{Registry: regWith(defs...)}, nil, phased("sen", signal.PhaseSensor, nil, newSigs...))
		r := rc()
		r.Phase, r.Prior = signal.PhaseSensor, prior
		d := e.Decide(context.Background(), r, engine.Policy{})
		var raw, got float64
		for _, c := range d.Contributions {
			raw += c.Weight * c.Score * c.Confidence
			got += c.Points
		}
		want := math.Min(raw, 4.0)
		if math.Abs(got-want) > 1e-9 || math.Abs(d.LayerTotals[3]-want) > 1e-9 {
			t.Fatalf("iter %d: raw=%v got=%v want=%v", iter, raw, got, want)
		}
		if len(d.Contributions) != nPrior+nNew {
			t.Fatalf("iter %d: contributions %d", iter, len(d.Contributions))
		}
	}
}

// Property (c): duplicate IDs are scored once, prior first, deterministically.
func TestPropertyDuplicateIDsIgnored(t *testing.T) {
	d1 := def("l3.dup.a", 3, 1, signal.CatProxy)
	sen := phased("sen", signal.PhaseSensor, nil, sig("l3.dup.a", 1, 1), sig("l3.dup.b", 1, 1), sig("l3.dup.b", 1, 1))
	reg := regWith(d1, def("l3.dup.b", 3, 1, signal.CatProxy))
	e := mustNew(t, engine.Config{Registry: reg}, nil, sen)
	var first engine.Decision
	for i := 0; i < 20; i++ {
		r := rc()
		r.Phase = signal.PhaseSensor
		// Prior carries the same ID twice with different strengths: the first wins.
		r.Prior = []signal.Signal{sig("l3.dup.a", 0.5, 1), sig("l3.dup.a", 1, 1), {ID: "l9.unknown.x", Score: 1, Confidence: 1}}
		d := e.Decide(context.Background(), r, engine.Policy{})
		if i == 0 {
			first = d
			if len(d.Contributions) != 2 {
				t.Fatalf("want 2 contributions, got %+v", d.Contributions)
			}
			for _, c := range d.Contributions {
				if c.SignalID == "l3.dup.a" && c.Points != 0.5 {
					t.Fatalf("prior duplicate must win with first strength: %+v", c)
				}
			}
			continue
		}
		if d.Risk != first.Risk || len(d.Contributions) != len(first.Contributions) {
			t.Fatal("non-deterministic")
		}
	}
	if e.(engine.Stats).UnknownSignals() == 0 {
		t.Fatal("unknown prior signal should be counted")
	}
}

func TestSensorPhaseDegraded(t *testing.T) {
	sen := &enginetest.FakeCollector{CName: "sen", CLayer: 3, CDefs: []signal.Def{def("l3.x.y", 3, 1, signal.CatProxy)}, Err: enginetest.ErrFake}
	e := mustNew(t, engine.Config{}, nil, enginetest.PhasedFake{FakeCollector: sen, PhaseList: []signal.Phase{signal.PhaseSensor}})
	r := rc()
	r.Phase = signal.PhaseSensor
	// Prior pushes risk into the degradation band (Challenge-15 .. Challenge).
	r.Prior = []signal.Signal{}
	d := e.Decide(context.Background(), r, engine.Policy{Mode: engine.ModeBalanced, Thresholds: &engine.Thresholds{Challenge: 4, Bot: 99}})
	if len(d.Degraded) != 1 || d.Degraded[0] != "sen" || d.Action != engine.ActionChallenge {
		t.Fatalf("%+v", d)
	}
}

func BenchmarkDecideSensorPhase(b *testing.B) {
	// 5 prior L1/L2 signals + all M2 sensor collectors stubbed (L2 session,
	// L3 browser with 11 defs, L4 device 5, L4 history 4, L5 consistency 8).
	var defs []signal.Def
	var prior []signal.Signal
	for i := 0; i < 5; i++ {
		id := fmt.Sprintf("l%d.pr.s%d", i%2+1, i)
		defs = append(defs, def(id, signal.Layer(i%2+1), 0.8, signal.CatProxy))
		prior = append(prior, sig(id, 0.5, 0.9))
	}
	var cols []signal.Collector
	for i, n := range []int{2, 11, 5, 4, 8} {
		var cd []signal.Def
		var cs []signal.Signal
		for j := 0; j < n; j++ {
			id := fmt.Sprintf("l%d.m2.c%ds%d", i%3+2, i, j)
			cd = append(cd, def(id, signal.Layer(i%3+2), 0.5, signal.CatUnknownBot))
			if j%3 == 0 {
				cs = append(cs, sig(id, 0.4, 0.9))
			}
		}
		cols = append(cols, phased(fmt.Sprintf("m2c%d", i), signal.PhaseSensor, cd, cs...))
	}
	e := mustNew(b, engine.Config{Registry: regWith(defs...)}, nil, cols...)
	r := rc()
	r.Phase, r.Prior = signal.PhaseSensor, prior
	p := engine.Policy{Mode: engine.ModeBalanced}
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e.Decide(ctx, r, p)
	}
}

// M3 phases (architecture 16.1): challenge replays the prior like sensor, beacon does not.
func TestChallengeAndBeaconPhases(t *testing.T) {
	prior := signal.Signal{ID: "l1.a.x", Score: 1, Confidence: 1}
	ch := phased("ch", signal.PhaseChallenge, []signal.Def{def("l7.a.c", 7, 1, signal.CatProxy)}, sig("l7.a.c", 1, 1))
	bc := phased("bc", signal.PhaseBeacon, []signal.Def{def("l6.a.b", 6, 1, signal.CatProxy)}, sig("l6.a.b", 1, 1))
	e := mustNew(t, engine.Config{Registry: regWith(def("l1.a.x", 1, 1, signal.CatProxy))}, nil, ch, bc)
	for _, tc := range []struct {
		ph      signal.Phase
		l1, l7  bool
		l6      bool
		mustRun string
	}{
		{signal.PhaseChallenge, true, true, false, "ch"},
		{signal.PhaseBeacon, false, false, true, "bc"},
	} {
		r := rc()
		r.Phase = tc.ph
		r.Prior = []signal.Signal{prior}
		d := e.Decide(context.Background(), r, engine.Policy{})
		if d.Phase != tc.ph {
			t.Fatalf("%s: phase %q", tc.ph, d.Phase)
		}
		if (d.LayerTotals[1] != 0) != tc.l1 || (d.LayerTotals[7] != 0) != tc.l7 || (d.LayerTotals[6] != 0) != tc.l6 {
			t.Fatalf("%s: layer totals %+v", tc.ph, d.LayerTotals)
		}
	}
}
