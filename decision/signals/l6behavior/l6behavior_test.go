package l6behavior

import (
	"context"
	"testing"

	"antibot/decision/signal"
)

func weights() map[string]float64 {
	m := map[string]float64{}
	for _, d := range Defs() {
		m[d.ID] = d.DefaultWeight
	}
	return m
}

func collect(t testing.TB, ph signal.Phase, b *signal.Behavior) map[string]signal.Signal {
	t.Helper()
	rc := &signal.RequestContext{Phase: ph, Behavior: b}
	s, err := New().Collect(context.Background(), rc)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]signal.Signal{}
	for _, x := range s {
		m[x.ID] = x
	}
	return m
}

// positive returns the summed positive log-odds points the signals would add.
func positive(m map[string]signal.Signal) float64 {
	w := weights()
	var sum float64
	for id, s := range m {
		if p := w[id] * s.Score * s.Confidence; p > 0 {
			sum += p
		}
	}
	return sum
}

func tr(v bool) *bool { return &v }

func f64(v float64) *float64 { return &v }

// Human-like profiles: none may add more than 1.5 points (guardrail, 16.9).
func humanProfiles() map[string]*signal.Behavior {
	return map[string]*signal.Behavior{
		"mouse": {DurMs: 900, Events: &signal.BehEvents{N: 14, Trusted: 14},
			Seq:     &signal.BehSeq{OK: tr(true), FirstType: "pointermove"},
			Pointer: &signal.BehPointer{N: 11, PathLen: 412, Straightness: 0.83, SpeedCv: 0.61, AccelCv: 1.2, CurvatureEntropy: 2.1, Overshoots: 1, Coalesced: 3.4, StepCv: f64(0.8), TurnMax: f64(1.9)},
			Clicks:  &signal.BehClicks{N: 1, CenterDist: []float64{0.21}, DwellMs: []float64{96}}},
		"keyboard-only": {DurMs: 1200, Events: &signal.BehEvents{N: 6, Trusted: 6},
			Keys: &signal.BehKeys{N: 10, DwellCv: 0.3, FlightCv: 0.5}},
		"touch": {DurMs: 700, Events: &signal.BehEvents{N: 9, Trusted: 9},
			Touch:   &signal.BehTouch{N: 6, RadiusVar: 0.2, ForceVar: 0.1},
			Pointer: &signal.BehPointer{N: 6, PathLen: 200, Straightness: 0.999, SpeedCv: 0.4, Coalesced: 1}},
		"accessibility-no-pointer": {DurMs: 1500, Events: &signal.BehEvents{N: 1, Trusted: 1},
			Clicks: &signal.BehClicks{N: 1, CenterDist: []float64{0}}},
		"very-slow": {DurMs: 28000, Events: &signal.BehEvents{N: 4, Trusted: 4},
			Pointer: &signal.BehPointer{N: 4, PathLen: 90, Straightness: 0.9, SpeedCv: 0.2, IdleMs: 20000}},
		"very-fast": {DurMs: 120, Events: &signal.BehEvents{N: 3, Trusted: 3},
			Clicks: &signal.BehClicks{N: 1, CenterDist: []float64{0.05}, DwellMs: []float64{30}}},
		"remote-desktop": {DurMs: 1000, Events: &signal.BehEvents{N: 8, Trusted: 8},
			Pointer: &signal.BehPointer{N: 5, PathLen: 900, Straightness: 0.7, SpeedCv: 0.8, Teleports: 4, Coalesced: 1},
			Clicks:  &signal.BehClicks{N: 2, CenterDist: []float64{0.3, 0.1}}},
		"slow-human-drag": {DurMs: 3000, Events: &signal.BehEvents{N: 40, Trusted: 40},
			Drag: &signal.BehDrag{N: 30, PathLen: 260, Straightness: 0.97, SpeedCv: 0.5, Overshoots: 1, DurMs: 1800}},
		"fast-human-drag": {DurMs: 1000, Events: &signal.BehEvents{N: 12, Trusted: 12},
			Drag: &signal.BehDrag{N: 8, PathLen: 260, Straightness: 0.96, SpeedCv: 0.45, DurMs: 220}},
		"trackpad-coalesced-1": {DurMs: 800, Events: &signal.BehEvents{N: 30, Trusted: 30},
			Pointer: &signal.BehPointer{N: 30, PathLen: 500, Straightness: 0.9, SpeedCv: 0.5, AccelCv: 1, CurvatureEntropy: 1.5, Coalesced: 1}},
		"phone-on-table": {DurMs: 1000, Events: &signal.BehEvents{N: 3, Trusted: 3},
			Motion: &signal.BehMotion{Available: true, Samples: 30, Noise: 0.004}},
		"empty": {},
	}
}

func TestHumanGuardrail(t *testing.T) {
	for name, b := range humanProfiles() {
		for _, ph := range []signal.Phase{signal.PhaseSensor, signal.PhaseChallenge, signal.PhaseBeacon} {
			if p := positive(collect(t, ph, b)); p > 1.5 {
				t.Errorf("%s/%s: %.2f points > 1.5", name, ph, p)
			}
		}
	}
}

func TestHumanProfilesAreMostlySilent(t *testing.T) {
	for name, b := range humanProfiles() {
		for id := range collect(t, signal.PhaseChallenge, b) {
			// Weak signals the guardrail test bounds: trackpads report one sample, remote desktops jump.
			weak := (name == "trackpad-coalesced-1" && id == IDUncoalesced) || (name == "remote-desktop" && id == IDTeleport)
			if id != IDNatural && !weak {
				t.Errorf("%s: unexpected %s", name, id)
			}
		}
	}
	if _, ok := collect(t, signal.PhaseSensor, humanProfiles()["mouse"])[IDNatural]; !ok {
		t.Error("natural mouse should earn the trust signal")
	}
	if _, ok := collect(t, signal.PhaseSensor, humanProfiles()["keyboard-only"])[IDNatural]; !ok {
		t.Error("natural typing should earn the trust signal")
	}
}

func TestBotRules(t *testing.T) {
	cases := []struct {
		name string
		ph   signal.Phase
		b    *signal.Behavior
		want string
	}{
		{"untrusted", signal.PhaseSensor, &signal.Behavior{Events: &signal.BehEvents{N: 3, Untrusted: 3}}, IDUntrusted},
		{"seq", signal.PhaseSensor, &signal.Behavior{Seq: &signal.BehSeq{OK: tr(false), Violations: 2}}, IDSeq},
		{"linear", signal.PhaseSensor, &signal.Behavior{Pointer: &signal.BehPointer{N: 20, PathLen: 600, Straightness: 1, SpeedCv: 0}}, IDLinear},
		{"teleport", signal.PhaseSensor, &signal.Behavior{Pointer: &signal.BehPointer{N: 4, Teleports: 5}}, IDTeleport},
		{"uncoalesced", signal.PhaseSensor, &signal.Behavior{Pointer: &signal.BehPointer{N: 40, PathLen: 800, Straightness: 0.8, SpeedCv: 0.5, Coalesced: 1}}, IDUncoalesced},
		{"centered", signal.PhaseSensor, &signal.Behavior{Clicks: &signal.BehClicks{N: 3, CenterDist: []float64{0, 0.01, 0}}}, IDCentered},
		{"keys", signal.PhaseSensor, &signal.Behavior{Keys: &signal.BehKeys{N: 12, DwellCv: 0.01, FlightCv: 0.02}}, IDKeysUniform},
		{"motion", signal.PhaseSensor, &signal.Behavior{Motion: &signal.BehMotion{Available: true, Samples: 50, Noise: 0}}, IDMotion},
		{"drag-linear", signal.PhaseChallenge, &signal.Behavior{Drag: &signal.BehDrag{N: 20, PathLen: 250, Straightness: 1, SpeedCv: 0.02, DurMs: 800}}, IDDrag},
		{"drag-instant", signal.PhaseChallenge, &signal.Behavior{Drag: &signal.BehDrag{N: 6, PathLen: 250, Straightness: 0.9, SpeedCv: 0.5, DurMs: 20}}, IDDrag},
	}
	for _, c := range cases {
		m := collect(t, c.ph, c.b)
		if _, ok := m[c.want]; !ok {
			t.Errorf("%s: %s missing (%v)", c.name, c.want, m)
		}
		if _, ok := m[IDNatural]; ok {
			t.Errorf("%s: natural emitted alongside a suspicion", c.name)
		}
	}
}

func TestUntrustedIgnoredInBeacon(t *testing.T) {
	b := &signal.Behavior{Events: &signal.BehEvents{N: 3, Untrusted: 3}}
	if _, ok := collect(t, signal.PhaseBeacon, b)[IDUntrusted]; ok {
		t.Fatal("untrusted must be skipped in the beacon phase")
	}
}

func TestDragOnlyWhenDragExists(t *testing.T) {
	b := &signal.Behavior{Drag: &signal.BehDrag{}}
	if len(collect(t, signal.PhaseChallenge, b)) != 0 {
		t.Fatal("empty drag must not fire")
	}
	b = &signal.Behavior{Drag: &signal.BehDrag{N: 3, PathLen: 300, DurMs: 10}}
	if len(collect(t, signal.PhaseChallenge, b)) != 0 {
		t.Fatal("drag below the sample minimum must not fire")
	}
}

func TestNilAndMetadata(t *testing.T) {
	c := New()
	if s, err := c.Collect(context.Background(), &signal.RequestContext{}); s != nil || err != nil {
		t.Fatal("nil behavior must be silent")
	}
	if !signal.IsInline(c) || !signal.RunsIn(c, signal.PhaseBeacon) || signal.RunsIn(c, signal.PhaseRequest) {
		t.Fatal("phases/inline")
	}
}

func BenchmarkCollect(b *testing.B) {
	rc := &signal.RequestContext{Phase: signal.PhaseSensor, Behavior: humanProfiles()["mouse"]}
	c := New()
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		_, _ = c.Collect(ctx, rc)
	}
}

func BenchmarkCollectBot(b *testing.B) {
	rc := &signal.RequestContext{Phase: signal.PhaseChallenge, Behavior: &signal.Behavior{
		Events:  &signal.BehEvents{N: 20, Untrusted: 20},
		Pointer: &signal.BehPointer{N: 20, PathLen: 600, Straightness: 1},
		Drag:    &signal.BehDrag{N: 20, PathLen: 250, Straightness: 1, DurMs: 20}}}
	c := New()
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		_, _ = c.Collect(ctx, rc)
	}
}

// Architecture 18.4: CDP-dispatched interpolated paths have jittered timestamps (speedCv well above 0.10) but equal steps.
func TestSyntheticTimingRobust(t *testing.T) {
	interp := func() *signal.BehPointer {
		return &signal.BehPointer{N: 24, PathLen: 480, Straightness: 1, SpeedCv: 0.45, Coalesced: 1, StepCv: f64(0.002), TurnMax: f64(0)}
	}
	got := collect(t, signal.PhaseChallenge, &signal.Behavior{Pointer: interp()})
	if _, ok := got[IDLinear]; !ok {
		t.Error("linear must fire on an equal-step path with jittered timing")
	}
	if _, ok := got[IDSynthetic]; !ok {
		t.Error("synthetic must fire on an interpolated path")
	}
	if w := weights()[IDSynthetic]; w != 1.5 {
		t.Errorf("synthetic weight = %v", w)
	}

	silent := map[string]func(p *signal.BehPointer) *signal.Behavior{
		"curved-jittery": func(p *signal.BehPointer) *signal.Behavior {
			p.Straightness, p.StepCv, p.TurnMax = 0.9, f64(0.6), f64(1.2)
			return &signal.Behavior{Pointer: p}
		},
		"straight-human-steps": func(p *signal.BehPointer) *signal.Behavior {
			p.StepCv, p.TurnMax = f64(0.4), f64(0.3)
			return &signal.Behavior{Pointer: p}
		},
		"touch": func(p *signal.BehPointer) *signal.Behavior {
			return &signal.Behavior{Pointer: p, Touch: &signal.BehTouch{N: 5}}
		},
		"old-client-no-fields": func(p *signal.BehPointer) *signal.Behavior {
			p.StepCv, p.TurnMax = nil, nil
			return &signal.Behavior{Pointer: p}
		},
		"coalesced": func(p *signal.BehPointer) *signal.Behavior {
			p.Coalesced = 3
			return &signal.Behavior{Pointer: p}
		},
	}
	for name, mk := range silent {
		m := collect(t, signal.PhaseChallenge, mk(interp()))
		if _, ok := m[IDSynthetic]; ok && name != "" {
			t.Errorf("%s: synthetic fired", name)
		}
		if name != "coalesced" {
			if _, ok := m[IDLinear]; ok {
				t.Errorf("%s: linear fired", name)
			}
		}
	}
	// coalesced human-like device with equal steps still trips linear (rule 18.4 does not need coalescing).
	p := interp()
	p.Coalesced = 3
	if _, ok := collect(t, signal.PhaseChallenge, &signal.Behavior{Pointer: p})[IDLinear]; !ok {
		t.Error("linear should not depend on coalescing")
	}

	// < 15 samples: synthetic silent, linear (>= 8) still fires
	p = interp()
	p.N = 12
	m := collect(t, signal.PhaseChallenge, &signal.Behavior{Pointer: p})
	if _, ok := m[IDSynthetic]; ok {
		t.Error("synthetic fired below 15 samples")
	}
	if _, ok := m[IDLinear]; !ok {
		t.Error("linear should fire at 12 samples")
	}
	// missing coalesced (0 = not reported) never fires synthetic
	p = interp()
	p.Coalesced = 0
	if _, ok := collect(t, signal.PhaseChallenge, &signal.Behavior{Pointer: p})[IDSynthetic]; ok {
		t.Error("synthetic fired with coalesced unreported")
	}
	// jittery-but-straight path with a low-but-not-tiny stepCv: linear scale and synthetic boundary
	p = interp()
	p.StepCv, p.TurnMax = f64(0.08), f64(0.019)
	m = collect(t, signal.PhaseChallenge, &signal.Behavior{Pointer: p})
	if _, ok := m[IDSynthetic]; !ok {
		t.Error("synthetic should fire at stepCv 0.08 / turnMax 0.019")
	}
	if _, ok := m[IDLinear]; ok {
		t.Error("linear must not fire at stepCv 0.08 with speedCv 0.45")
	}
}
