package engine_test

import (
	"context"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"antibot/decision/engine"
	"antibot/decision/engine/enginetest"
	"antibot/decision/signal"
)

func def(id string, l signal.Layer, w float64, c signal.Category) signal.Def {
	return signal.Def{ID: id, Layer: l, DefaultWeight: w, Category: c, Description: "desc " + id}
}

func sig(id string, score, conf float64) signal.Signal {
	return signal.Signal{ID: id, Score: score, Confidence: conf, Detail: "detail " + id}
}

// fc builds a fake collector whose defs are derived from the defs argument.
func fc(name string, defs []signal.Def, sigs ...signal.Signal) *enginetest.FakeCollector {
	return &enginetest.FakeCollector{CName: name, CLayer: defs[0].Layer, CDefs: defs, Signals: sigs}
}

func mustNew(t testing.TB, cfg engine.Config, en signal.Enricher, cs ...signal.Collector) engine.Engine {
	t.Helper()
	e, err := engine.New(cfg, en, cs...)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func rc() *signal.RequestContext {
	return &signal.RequestContext{RequestID: "r1", ClientIP: netip.MustParseAddr("203.0.113.9")}
}

func TestDefaultsAndDuplicates(t *testing.T) {
	reg := signal.NewRegistry()
	a := fc("a", []signal.Def{def("l1.a", 1, 1, "")})
	b := fc("a", []signal.Def{def("l1.b", 1, 1, "")})
	if _, err := engine.New(engine.Config{Registry: reg}, nil, a, b); err == nil {
		t.Fatal("duplicate collector names must error")
	}
	c := fc("c", []signal.Def{def("l1.a", 1, 1, "")})
	d := fc("d", []signal.Def{def("l1.a", 1, 1, "")})
	if _, err := engine.New(engine.Config{}, nil, c, d); err == nil {
		t.Fatal("duplicate signal ids must error")
	}
	if _, err := engine.New(engine.Config{}, nil, nil); err == nil {
		t.Fatal("nil collector must error")
	}
	e := mustNew(t, engine.Config{Registry: reg}, nil, a)
	if _, ok := reg.Lookup("l1.a"); !ok {
		t.Fatal("defs not registered")
	}
	dec := e.Decide(context.Background(), nil, engine.Policy{})
	if dec.EngineVersion != "heuristic-v1" || dec.Action != engine.ActionAllow {
		t.Fatalf("%+v", dec)
	}
	if got := mustNew(t, engine.Config{Version: "v9"}, nil).Decide(context.Background(), rc(), engine.Policy{}).EngineVersion; got != "v9" {
		t.Fatal(got)
	}
}

func TestSpecDefaultsScoring(t *testing.T) {
	// bias -3 + 2.0 -> z=-1
	e := mustNew(t, engine.Config{}, nil, fc("a", []signal.Def{def("l1.a", 1, 4, "")}, sig("l1.a", 0.5, 1)))
	d := e.Decide(context.Background(), rc(), engine.Policy{Mode: engine.ModeBalanced})
	if d.LogOdds != -1 {
		t.Fatalf("z=%v", d.LogOdds)
	}
	if d.Risk < 26.8 || d.Risk > 26.9 {
		t.Fatalf("risk=%v", d.Risk)
	}
	if len(d.Contributions) != 1 || d.Contributions[0].Points != 2 || d.Features["l1.a"] != 0.5 {
		t.Fatalf("%+v", d)
	}
}

// pointsCollector: one signal per layer-1 def with given weight and score 1.
func ptsEngine(t testing.TB, pts float64, extra ...signal.Collector) engine.Engine {
	d := def("l1.p", signal.LayerNetwork, pts, signal.CatUnknownBot)
	cs := append([]signal.Collector{fc("p", []signal.Def{d}, sig("l1.p", 1, 1))}, extra...)
	return mustNew(t, engine.Config{LayerCapPos: 1000}, nil, cs...)
}

func zFor(risk float64) float64 { return mathLogit(risk / 100) }

func TestThresholdBoundaries(t *testing.T) {
	type tc struct {
		name string
		mode engine.Mode
		ct   engine.ChallengeType
		ba   engine.BotAction
		th   *engine.Thresholds
		risk float64
		want engine.Action
	}
	cases := []tc{
		{"strict below", engine.ModeStrict, engine.ChallengeInvisible, engine.BotActionDecoy, nil, 29.99, engine.ActionAllow},
		{"strict challenge", engine.ModeStrict, engine.ChallengeInvisible, engine.BotActionDecoy, nil, 30.01, engine.ActionChallenge},
		{"strict bot", engine.ModeStrict, engine.ChallengeInvisible, engine.BotActionDecoy, nil, 60.01, engine.ActionDeceive},
		{"strict just below bot", engine.ModeStrict, engine.ChallengeInvisible, engine.BotActionDecoy, nil, 59.9, engine.ActionChallenge},
		{"balanced allow", engine.ModeBalanced, engine.ChallengeInvisible, engine.BotActionDecoy, nil, 44.9, engine.ActionAllow},
		{"balanced challenge", engine.ModeBalanced, engine.ChallengeInvisible, engine.BotActionDecoy, nil, 45.1, engine.ActionChallenge},
		{"balanced tarpit", engine.ModeBalanced, engine.ChallengeInvisible, engine.BotActionTarpit, nil, 80.1, engine.ActionBlock},
		{"balanced block", engine.ModeBalanced, engine.ChallengeInvisible, engine.BotActionBlock, nil, 80.1, engine.ActionBlock},
		{"balanced notfound", engine.ModeBalanced, engine.ChallengeInvisible, engine.BotActionNotFound, nil, 80.1, engine.ActionBlock},
		{"permissive allow", engine.ModePermissive, engine.ChallengeInvisible, engine.BotActionDecoy, nil, 69.9, engine.ActionAllow},
		{"permissive challenge", engine.ModePermissive, engine.ChallengeInvisible, engine.BotActionDecoy, nil, 70.1, engine.ActionChallenge},
		{"permissive bot", engine.ModePermissive, engine.ChallengeInvisible, engine.BotActionDecoy, nil, 92.1, engine.ActionDeceive},
		{"unknown mode = balanced", "", engine.ChallengeInvisible, "", nil, 50, engine.ActionChallenge},
		{"custom allow", engine.ModeStrict, engine.ChallengeInvisible, engine.BotActionDecoy, &engine.Thresholds{Challenge: 90, Bot: 95}, 80, engine.ActionAllow},
		{"custom challenge", engine.ModeStrict, engine.ChallengeInvisible, engine.BotActionDecoy, &engine.Thresholds{Challenge: 10, Bot: 95}, 50, engine.ActionChallenge},
		{"custom bot", engine.ModePermissive, engine.ChallengeInvisible, engine.BotActionBlock, &engine.Thresholds{Challenge: 10, Bot: 20}, 50, engine.ActionBlock},
		{"none -> allow", engine.ModeBalanced, engine.ChallengeNone, engine.BotActionDecoy, nil, 50, engine.ActionAllow},
		{"none still bots", engine.ModeBalanced, engine.ChallengeNone, engine.BotActionDecoy, nil, 85, engine.ActionDeceive},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := ptsEngine(t, zFor(c.risk)+3)
			d := e.Decide(context.Background(), rc(), engine.Policy{Mode: c.mode, ChallengeType: c.ct, BotAction: c.ba, Thresholds: c.th})
			if d.Action != c.want {
				t.Fatalf("risk=%.2f action=%s want %s", d.Risk, d.Action, c.want)
			}
			if c.want == engine.ActionChallenge && d.ChallengeType != c.ct {
				t.Fatalf("challenge type %s", d.ChallengeType)
			}
			if c.want != engine.ActionChallenge && d.ChallengeType != "" {
				t.Fatalf("unexpected challenge type %s", d.ChallengeType)
			}
		})
	}
}

func TestExactBoundaryIsInclusive(t *testing.T) {
	// risk exactly 50 (z=0): Challenge=50 → challenge; Bot=50 → bot.
	e := ptsEngine(t, 3)
	d := e.Decide(context.Background(), rc(), engine.Policy{Thresholds: &engine.Thresholds{Challenge: 50, Bot: 90}})
	if d.Risk != 50 || d.Action != engine.ActionChallenge {
		t.Fatalf("%v %s", d.Risk, d.Action)
	}
	d = e.Decide(context.Background(), rc(), engine.Policy{Thresholds: &engine.Thresholds{Challenge: 10, Bot: 50}})
	if d.Action != engine.ActionDeceive {
		t.Fatal(d.Action)
	}
}

func TestPermissiveInteractiveDowngrade(t *testing.T) {
	e := ptsEngine(t, zFor(75)+3)
	d := e.Decide(context.Background(), rc(), engine.Policy{Mode: engine.ModePermissive, ChallengeType: engine.ChallengeInteractive})
	if d.Action != engine.ActionChallenge || d.ChallengeType != engine.ChallengeInvisible {
		t.Fatalf("%+v", d)
	}
	e = ptsEngine(t, zFor(50)+3)
	d = e.Decide(context.Background(), rc(), engine.Policy{Mode: engine.ModeBalanced, ChallengeType: engine.ChallengeInteractive})
	if d.ChallengeType != engine.ChallengeInteractive {
		t.Fatal(d.ChallengeType)
	}
	d = e.Decide(context.Background(), rc(), engine.Policy{Mode: engine.ModeBalanced})
	if d.ChallengeType != engine.ChallengeInvisible {
		t.Fatal("empty challenge type should default to invisible")
	}
}

func TestVetoes(t *testing.T) {
	defs := []signal.Def{
		def("l1.agent.verified", 1, -1, signal.CatVerifiedAgent),
		def("l2.ua.tool", 2, 0, signal.CatAutomationTool),
		def("l1.big", 1, 3, signal.CatDatacenter),
	}
	allow := signal.Signal{ID: "l1.agent.verified", Score: 1, Confidence: 1, Veto: signal.VetoAllow}
	bot := signal.Signal{ID: "l2.ua.tool", Score: 0, Confidence: 0, Veto: signal.VetoBot}
	big := sig("l1.big", 1, 1)
	cases := []struct {
		name       string
		sigs       []signal.Signal
		ba         engine.BotAction
		want       engine.Action
		vetoedBy   string
		wantCat    signal.Category
		disabledID string
	}{
		{"allow beats bot", []signal.Signal{bot, allow, big}, engine.BotActionDecoy, engine.ActionAllow, "l1.agent.verified", signal.CatVerifiedAgent, ""},
		{"bot decoy", []signal.Signal{bot}, engine.BotActionDecoy, engine.ActionDeceive, "l2.ua.tool", signal.CatAutomationTool, ""},
		{"bot tarpit", []signal.Signal{bot}, engine.BotActionTarpit, engine.ActionBlock, "l2.ua.tool", signal.CatAutomationTool, ""},
		{"bot block", []signal.Signal{bot}, engine.BotActionBlock, engine.ActionBlock, "l2.ua.tool", signal.CatAutomationTool, ""},
		{"bot notfound", []signal.Signal{bot}, engine.BotActionNotFound, engine.ActionBlock, "l2.ua.tool", signal.CatAutomationTool, ""},
		{"disabled veto ignored", []signal.Signal{bot}, engine.BotActionDecoy, engine.ActionAllow, "", signal.CatNone, "l2.ua.tool"},
		{"signal category override", []signal.Signal{{ID: "l2.ua.tool", Veto: signal.VetoBot, Category: signal.CatKnownBad}}, "", engine.ActionDeceive, "l2.ua.tool", signal.CatKnownBad, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := mustNew(t, engine.Config{}, nil, fc("c", defs, c.sigs...))
			p := engine.Policy{Mode: engine.ModeBalanced, BotAction: c.ba}
			if c.disabledID != "" {
				p.DisabledSignals = []string{c.disabledID}
			}
			d := e.Decide(context.Background(), rc(), p)
			if d.Action != c.want || d.VetoedBy != c.vetoedBy || d.Category != c.wantCat {
				t.Fatalf("%+v", d)
			}
		})
	}
}

func TestVetoAllowNotDegraded(t *testing.T) {
	defs := []signal.Def{def("l1.v", 1, 3.5, signal.CatVerifiedAgent)}
	good := fc("good", defs, signal.Signal{ID: "l1.v", Score: 1, Confidence: 1, Veto: signal.VetoAllow})
	bad := &enginetest.FakeCollector{CName: "bad", CLayer: 2, Err: enginetest.ErrFake}
	e := mustNew(t, engine.Config{}, nil, good, bad)
	d := e.Decide(context.Background(), rc(), engine.Policy{Mode: engine.ModeStrict})
	if d.Action != engine.ActionAllow || len(d.Degraded) != 1 {
		t.Fatalf("%+v", d)
	}
}

func TestWhitelist(t *testing.T) {
	col := fc("c", []signal.Def{def("l1.a", 1, 10, signal.CatDatacenter)}, sig("l1.a", 1, 1))
	wl := enginetest.StaticWhitelist{Prefixes: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}}
	e := mustNew(t, engine.Config{Whitelist: wl}, nil, col)
	d := e.Decide(context.Background(), rc(), engine.Policy{Mode: engine.ModeStrict})
	if d.Action != engine.ActionWhitelist || d.VetoedBy != "whitelist" || col.Calls() != 0 {
		t.Fatalf("%+v calls=%d", d, col.Calls())
	}
	if _, ok := d.Features["l1.a"]; !ok {
		t.Fatal("features must be complete")
	}
	r := rc()
	r.ClientIP = netip.MustParseAddr("198.51.100.1")
	d = e.Decide(context.Background(), r, engine.Policy{Mode: engine.ModeBalanced})
	if d.Action != engine.ActionChallenge || col.Calls() != 1 {
		t.Fatalf("%+v", d)
	}
}

func TestWhitelistIsPerOrg(t *testing.T) {
	col := fc("c", []signal.Def{def("l1.a", 1, 10, signal.CatDatacenter)}, sig("l1.a", 1, 1))
	wl := enginetest.StaticWhitelist{Org: "orgA", Prefixes: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}}
	e := mustNew(t, engine.Config{Whitelist: wl}, nil, col)
	a := rc()
	a.OrgID = "orgA"
	if d := e.Decide(context.Background(), a, engine.Policy{Mode: engine.ModeStrict}); d.Action != engine.ActionWhitelist {
		t.Fatalf("org A: %s", d.Action)
	}
	b := rc()
	b.OrgID = "orgB"
	if d := e.Decide(context.Background(), b, engine.Policy{Mode: engine.ModeStrict}); d.Action == engine.ActionWhitelist {
		t.Fatal("org B must not inherit org A's whitelist")
	}
}

type panicWL struct{}

func (panicWL) Contains(string, netip.Addr) bool { panic("boom") }

func TestWhitelistPanicIsNotWhitelisted(t *testing.T) {
	e := mustNew(t, engine.Config{Whitelist: panicWL{}}, nil)
	if d := e.Decide(context.Background(), rc(), engine.Policy{}); d.Action != engine.ActionAllow {
		t.Fatal(d.Action)
	}
}

func TestLayerCaps(t *testing.T) {
	defs := []signal.Def{
		def("l1.a", 1, 3, signal.CatDatacenter), def("l1.b", 1, 3, signal.CatProxy),
		def("l1.t1", 1, -2, ""), def("l1.t2", 1, -2, ""),
		def("l2.a", 2, 1, signal.CatHeadless),
	}
	col := fc("c", defs, sig("l1.a", 1, 1), sig("l1.b", 1, 1), sig("l1.t1", 1, 1), sig("l1.t2", 1, 1), sig("l2.a", 1, 1))
	e := mustNew(t, engine.Config{}, nil, col)
	d := e.Decide(context.Background(), rc(), engine.Policy{})
	// L1 pos 6 → scaled to 4 (x2/3): a=2,b=2; neg -4 → -2: t1=-1,t2=-1; L1 total 2; L2 1; z=-3+2+1=0.
	pts := map[string]float64{}
	for _, c := range d.Contributions {
		pts[c.SignalID] = c.Points
	}
	want := map[string]float64{"l1.a": 2, "l1.b": 2, "l1.t1": -1, "l1.t2": -1, "l2.a": 1}
	for k, v := range want {
		if diff := pts[k] - v; diff > 1e-9 || diff < -1e-9 {
			t.Fatalf("%s=%v want %v", k, pts[k], v)
		}
	}
	if d.LayerTotals[1] < 2-1e-9 || d.LayerTotals[1] > 2+1e-9 || d.LogOdds < -1e-9 || d.LogOdds > 1e-9 || d.Risk < 49.99 || d.Risk > 50.01 {
		t.Fatalf("%+v", d)
	}
	if d.Category != signal.CatDatacenter { // tie a/b → sorted by ID
		t.Fatal(d.Category)
	}
	// Under cap: no scaling.
	d = mustNew(t, engine.Config{}, nil, fc("c", defs, sig("l1.a", 1, 1), sig("l1.t1", 0.5, 1))).Decide(context.Background(), rc(), engine.Policy{})
	if d.Contributions[0].Points != 3 || d.Contributions[1].Points != -1 {
		t.Fatalf("%+v", d.Contributions)
	}
}

func TestNegativeOnlyAndCategoryNone(t *testing.T) {
	defs := []signal.Def{def("l1.res", 1, -1.5, signal.CatNone)}
	d := mustNew(t, engine.Config{}, nil, fc("c", defs, sig("l1.res", 1, 1))).Decide(context.Background(), rc(), engine.Policy{})
	if d.Category != signal.CatNone || d.LogOdds != -4.5 || len(d.Reasons) != 0 {
		t.Fatalf("%+v", d)
	}
}

func TestOverridesDisabledUnknown(t *testing.T) {
	defs := []signal.Def{def("l1.a", 1, 1, signal.CatDatacenter), def("l1.b", 1, 1, signal.CatProxy)}
	col := fc("c", defs, sig("l1.a", 1, 1), sig("l1.b", 1, 1), sig("l9.nope", 1, 1))
	obs := &recObserver{}
	e, err := engine.NewWithOptions(engine.Config{}, nil, []engine.Option{engine.WithObserver(obs)}, col)
	if err != nil {
		t.Fatal(err)
	}
	d := e.Decide(context.Background(), rc(), engine.Policy{
		WeightOverrides: map[string]float64{"l1.a": 3}, DisabledSignals: []string{"l1.b"},
	})
	if len(d.Contributions) != 1 || d.Contributions[0].SignalID != "l1.a" || d.Contributions[0].Weight != 3 || d.Contributions[0].Points != 3 {
		t.Fatalf("%+v", d.Contributions)
	}
	if d.Features["l1.b"] != 1 { // features keep raw values
		t.Fatal(d.Features)
	}
	if _, ok := d.Features["l9.nope"]; ok {
		t.Fatal("unknown signal in features")
	}
	if e.(engine.Stats).UnknownSignals() != 1 || obs.unknown != 1 || obs.hits != 2 || obs.done["c"] != 1 {
		t.Fatalf("%+v %d", obs, e.(engine.Stats).UnknownSignals())
	}
	// Override to zero removes contribution.
	d = e.Decide(context.Background(), rc(), engine.Policy{WeightOverrides: map[string]float64{"l1.a": 0, "l1.b": 0}})
	if len(d.Contributions) != 0 {
		t.Fatal(d.Contributions)
	}
}

type recObserver struct {
	mu      sync.Mutex
	unknown int
	hits    int
	done    map[string]int
}

func (r *recObserver) CollectorDone(n string, _ time.Duration, _ error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.done == nil {
		r.done = map[string]int{}
	}
	r.done[n]++
}
func (r *recObserver) SignalHit(string)     { r.hits++ }
func (r *recObserver) UnknownSignal(string) { r.unknown++ }

func TestCategorySelectionAndReasons(t *testing.T) {
	defs := []signal.Def{
		def("l1.a", 1, 1, signal.CatDatacenter), def("l2.b", 2, 2, signal.CatHeadless),
		def("l3.c", 3, 1.5, signal.CatProxy), def("l4.d", 4, 0.5, signal.CatTor),
	}
	b := sig("l2.b", 1, 1)
	b.Detail = ""
	c := sig("l3.c", 1, 1)
	c.Category = signal.CatClickFarm
	e := mustNew(t, engine.Config{}, nil, fc("c", defs, sig("l1.a", 1, 1), b, c, sig("l4.d", 1, 1)))
	d := e.Decide(context.Background(), rc(), engine.Policy{})
	if d.Category != signal.CatHeadless {
		t.Fatal(d.Category)
	}
	want := []string{"desc l2.b", "detail l3.c", "detail l1.a"}
	if !reflect.DeepEqual(d.Reasons, want) {
		t.Fatalf("%v", d.Reasons)
	}
	if d.Contributions[1].Category != signal.CatClickFarm {
		t.Fatal("signal category override lost")
	}
	// Sorted by |points| desc.
	for i := 1; i < len(d.Contributions); i++ {
		if abs(d.Contributions[i].Points) > abs(d.Contributions[i-1].Points) {
			t.Fatal("not sorted")
		}
	}
}

func TestDegradation(t *testing.T) {
	defs := []signal.Def{def("l1.a", 1, 1, signal.CatDatacenter)}
	trust := []signal.Def{def("l1.v", 1, 0, signal.CatVerifiedAgent)}
	mk := func(bad signal.Collector, score float64, ct engine.ChallengeType, mode engine.Mode, veto signal.Veto) engine.Decision {
		// z = -3 + score*? use weight to hit risk targets
		e := mustNew(t, engine.Config{CollectorTimeout: 20 * time.Millisecond}, nil,
			fc("ok", defs, sig("l1.a", score, 1)), bad)
		_ = veto
		return e.Decide(context.Background(), rc(), engine.Policy{Mode: mode, ChallengeType: ct})
	}
	_ = trust
	badKinds := map[string]func() signal.Collector{
		"error": func() signal.Collector {
			return &enginetest.FakeCollector{CName: "bad", CLayer: 2, Err: enginetest.ErrFake}
		},
		"panic":   func() signal.Collector { return &enginetest.FakeCollector{CName: "bad", CLayer: 2, Panic: "x"} },
		"timeout": func() signal.Collector { return &enginetest.FakeCollector{CName: "bad", CLayer: 2, Delay: time.Second} },
		"ignorer": func() signal.Collector {
			return &enginetest.FakeCollector{CName: "bad", CLayer: 2, Delay: 300 * time.Millisecond, IgnoreCtx: true}
		},
	}
	for name, mkBad := range badKinds {
		t.Run(name, func(t *testing.T) {
			// risk at score 0 = 4.7 (bias -3) ; balanced challenge 45 → 30 cutoff; 4.7 < 30 → allow
			d := mk(mkBad(), 0, engine.ChallengeInvisible, engine.ModeBalanced, 0)
			if d.Action != engine.ActionAllow || !reflect.DeepEqual(d.Degraded, []string{"bad"}) {
				t.Fatalf("%+v", d)
			}
		})
	}
	// Collector def for "bad" is empty; make it produce defs so risk can be tuned: use strict mode (cutoff 15).
	d := mk(badKinds["error"](), 0, engine.ChallengeInvisible, engine.ModeStrict, 0)
	if d.Action != engine.ActionAllow { // risk 4.7 < 15
		t.Fatalf("%+v", d)
	}
	// Weight 1 score 1 → z=-2, risk 11.9: strict cutoff 15 → allow; make weight bigger via custom thresholds.
	e := mustNew(t, engine.Config{}, nil, fc("ok", defs, sig("l1.a", 1, 1)), badKinds["error"]())
	th := &engine.Thresholds{Challenge: 20, Bot: 90} // 20-15=5 <= 11.9 → degrade challenge
	d = e.Decide(context.Background(), rc(), engine.Policy{Thresholds: th})
	if d.Action != engine.ActionChallenge || d.ChallengeType != engine.ChallengeInvisible {
		t.Fatalf("%+v", d)
	}
	d = e.Decide(context.Background(), rc(), engine.Policy{Thresholds: th, ChallengeType: engine.ChallengeNone})
	if d.Action != engine.ActionAllow {
		t.Fatal("none must not challenge")
	}
	// Below challenge-15 stays allow.
	d = e.Decide(context.Background(), rc(), engine.Policy{Thresholds: &engine.Thresholds{Challenge: 30, Bot: 90}})
	if d.Action != engine.ActionAllow { // 11.9 < 15
		t.Fatal(d.Action)
	}
	// Bot-level risk with degradation stays bot.
	d = e.Decide(context.Background(), rc(), engine.Policy{Thresholds: &engine.Thresholds{Challenge: 1, Bot: 5}})
	if d.Action != engine.ActionDeceive {
		t.Fatal(d.Action)
	}
}

func TestTimeoutReturnsPromptlyNoLeakWrites(t *testing.T) {
	slow := &enginetest.FakeCollector{CName: "slow", CLayer: 1, Delay: 400 * time.Millisecond, IgnoreCtx: true,
		Signals: []signal.Signal{sig("l1.s", 1, 1)}, CDefs: []signal.Def{def("l1.s", 1, 9, signal.CatDatacenter)}}
	e := mustNew(t, engine.Config{CollectorTimeout: 15 * time.Millisecond}, nil, slow)
	start := time.Now()
	d := e.Decide(context.Background(), rc(), engine.Policy{})
	el := time.Since(start)
	if el > 300*time.Millisecond { // delay is 400 ms: anything below proves the timeout cut the wait
		t.Fatalf("took %v", el)
	}
	if !reflect.DeepEqual(d.Degraded, []string{"slow"}) || len(d.Contributions) != 0 {
		t.Fatalf("%+v", d)
	}
	time.Sleep(450 * time.Millisecond) // late result must not mutate anything
	if len(d.Contributions) != 0 {
		t.Fatal("late result leaked")
	}
}

func TestParentContextCancel(t *testing.T) {
	slow := &enginetest.FakeCollector{CName: "slow", CLayer: 1, Delay: time.Second, CDefs: []signal.Def{def("l1.s", 1, 1, "")}}
	e := mustNew(t, engine.Config{CollectorTimeout: time.Second}, nil, slow)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	start := time.Now()
	d := e.Decide(ctx, rc(), engine.Policy{})
	if time.Since(start) > 800*time.Millisecond || len(d.Degraded) != 1 {
		t.Fatalf("%v %+v", time.Since(start), d)
	}
}

func TestEnricher(t *testing.T) {
	col := fc("c", []signal.Def{def("l1.a", 1, 1, "")})
	for name, en := range map[string]signal.Enricher{
		"error": enginetest.StaticEnricher{Err: enginetest.ErrFake},
		"panic": enginetest.StaticEnricher{Panic: "boom"},
	} {
		d := mustNew(t, engine.Config{}, en, col).Decide(context.Background(), rc(), engine.Policy{})
		if !reflect.DeepEqual(d.Degraded, []string{"enrich"}) || d.Action != engine.ActionAllow {
			t.Fatalf("%s %+v", name, d)
		}
	}
	// Success enriches rc before collectors see it.
	var seen string
	spy := &spyCollector{fn: func(r *signal.RequestContext) { seen = r.Enrich.Country }}
	r := rc()
	d := mustNew(t, engine.Config{}, enginetest.StaticEnricher{Enrichment: signal.Enrichment{Country: "CH"}}, spy).Decide(context.Background(), r, engine.Policy{})
	if seen != "CH" || len(d.Degraded) != 0 {
		t.Fatal(seen, d.Degraded)
	}
	// Enrichment failure + degraded + whitelist: whitelist wins and is reported.
	wl := enginetest.StaticWhitelist{Prefixes: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}}
	d = mustNew(t, engine.Config{Whitelist: wl}, enginetest.StaticEnricher{Err: enginetest.ErrFake}, col).Decide(context.Background(), rc(), engine.Policy{})
	if d.Action != engine.ActionWhitelist || len(d.Degraded) != 1 {
		t.Fatalf("%+v", d)
	}
}

type spyCollector struct{ fn func(*signal.RequestContext) }

func (s *spyCollector) Name() string        { return "spy" }
func (s *spyCollector) Layer() signal.Layer { return 1 }
func (s *spyCollector) Defs() []signal.Def  { return nil }
func (s *spyCollector) Collect(_ context.Context, r *signal.RequestContext) ([]signal.Signal, error) {
	s.fn(r)
	return nil, nil
}

type fakeModel struct {
	v    float64
	err  error
	pan  bool
	seen map[string]float64
}

func (m *fakeModel) Name() string { return "fm" }
func (m *fakeModel) Predict(f map[string]float64) (float64, error) {
	if m.pan {
		panic("model boom")
	}
	m.seen = f
	return m.v, m.err
}

func TestDeterminismAndFeatures(t *testing.T) {
	var cols []signal.Collector
	var ids []string
	for i := 0; i < 8; i++ {
		id := fmt.Sprintf("l%d.x.s%d", i%4+1, i)
		ids = append(ids, id)
		cols = append(cols, fc(fmt.Sprintf("c%d", i), []signal.Def{def(id, signal.Layer(i%4+1), 0.7, signal.CatProxy)}, sig(id, 0.5, 0.8)))
	}
	// Silent collector: defs only.
	cols = append(cols, fc("silent", []signal.Def{def("l5.silent", 5, 1, "")}))
	e := mustNew(t, engine.Config{CollectorTimeout: 5 * time.Second}, nil, cols...)
	first := e.Decide(context.Background(), rc(), engine.Policy{})
	if len(first.Features) != 9 || first.Features["l5.silent"] != 0 || first.Features[ids[0]] != 0.4 {
		t.Fatalf("%v", first.Features)
	}
	for i := 0; i < 1000; i++ {
		d := e.Decide(context.Background(), rc(), engine.Policy{})
		d.Duration = first.Duration
		if !reflect.DeepEqual(d, first) {
			t.Fatalf("iteration %d differs", i)
		}
	}
	if first.Duration < 0 {
		t.Fatal("duration not measured")
	}
}

func TestExplain(t *testing.T) {
	defs := []signal.Def{def("l1.a", 1, 2, signal.CatDatacenter), def("l1.v", 1, 0, signal.CatVerifiedAgent)}
	e := mustNew(t, engine.Config{}, nil, fc("c", defs, sig("l1.a", 1, 1)), &enginetest.FakeCollector{CName: "bad", CLayer: 2, Err: enginetest.ErrFake})
	d := e.Decide(context.Background(), rc(), engine.Policy{Thresholds: &engine.Thresholds{Challenge: 10, Bot: 95}})
	s := engine.Explain(d)
	for _, w := range []string{"action=CHALLENGE", "challenge=invisible", "degraded: bad", "L1 +2.000", "l1.a", "detail l1.a", "reasons:", "heuristic-v1"} {
		if !strings.Contains(s, w) {
			t.Fatalf("missing %q in\n%s", w, s)
		}
	}
	d.Action, d.VetoedBy = engine.ActionDeceive, "l2.x"
	s = engine.Explain(d)
	if !strings.Contains(s, "bot_action=") || !strings.Contains(s, "decided by: l2.x") {
		t.Fatal(s)
	}
	if engine.Explain(engine.Decision{Action: engine.ActionAllow}) == "" {
		t.Fatal("empty")
	}
}

func TestConcurrentDecideRace(t *testing.T) {
	defs := []signal.Def{def("l1.a", 1, 1, signal.CatDatacenter)}
	e := mustNew(t, engine.Config{}, nil, fc("a", defs, sig("l1.a", 1, 1)), &enginetest.FakeCollector{CName: "b", CLayer: 2, Err: enginetest.ErrFake})
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				e.Decide(context.Background(), rc(), engine.Policy{})
			}
		}()
	}
	wg.Wait()
}

func BenchmarkDecide(b *testing.B) {
	var cols []signal.Collector
	for i := 0; i < 12; i++ {
		id := fmt.Sprintf("l%d.b.s%d", i%8+1, i)
		cols = append(cols, fc(fmt.Sprintf("c%d", i), []signal.Def{def(id, signal.Layer(i%8+1), 0.5, signal.CatProxy)}, sig(id, 0.5, 0.9)))
	}
	e := mustNew(b, engine.Config{}, nil, cols...)
	r := rc()
	p := engine.Policy{Mode: engine.ModeBalanced}
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e.Decide(ctx, r, p)
	}
}
