// Package l6behavior implements the L6 behaviour collector (architecture 16.2,
// 16.9). It scores the aggregates in rc.Behavior (sensor payload l6, PoW/puzzle
// verify body l6, or beacon l6) and performs no I/O.
//
// Absence of input is never suspicious: every rule needs a minimum sample and
// fires only on clearly mechanical statistics. See README.md for the thresholds
// and the false-positive notes.
package l6behavior

import (
	"context"

	"antibot/decision/signal"
)

// Signal IDs.
const (
	IDUntrusted   = "l6.events.untrusted"
	IDSeq         = "l6.seq.impossible"
	IDLinear      = "l6.pointer.linear"
	IDSynthetic   = "l6.pointer.synthetic"
	IDTeleport    = "l6.pointer.teleport"
	IDUncoalesced = "l6.pointer.uncoalesced"
	IDCentered    = "l6.click.centered"
	IDKeysUniform = "l6.keys.uniform"
	IDMotion      = "l6.motion.static"
	IDDrag        = "l6.drag.robotic"
	IDNatural     = "l6.input.natural"
)

// Thresholds (documented in README.md). Conservative on purpose.
const (
	LinearMinPoints   = 8     // pointer samples needed for the linear rule
	LinearMinPathLen  = 150.0 // px
	LinearStraight    = 0.995 // straightness >= this ...
	LinearSpeedCv     = 0.10  // ... and speed CV <= this ...
	LinearStepCv      = 0.05  // ... or step-length CV <= this (timing independent, 18.4)
	SyntheticMinN     = 15    // pointer samples needed for the synthetic rule
	SyntheticStepCv   = 0.10  // step-length CV <= this ...
	SyntheticTurnMax  = 0.02  // ... and the largest turning angle (rad) <= this, with no coalescing
	TeleportMin       = 3     // teleports (jumps) needed
	UncoalescedMinN   = 15    // pointer samples needed
	UncoalescedMax    = 1.05  // mean coalesced length <= this
	CenteredMinClicks = 2     // clicks needed (2 = weak, >= 3 = full)
	CenteredDist      = 0.02  // normalised distance from target centre
	KeysMinN          = 8     // keystrokes needed
	KeysCv            = 0.05  // dwell and flight CV below this
	MotionMinSamples  = 20    // device-motion samples needed
	MotionNoise       = 1e-4  // noise at or below this = static emulated sensor
	DragMinN          = 5     // drag samples needed
	DragInstantMs     = 60.0  // a drag this short over a real distance is scripted
	DragMinPath       = 100.0 // px
	NaturalMinPoints  = 10    // pointer samples for the trust signal
)

var defs = []signal.Def{
	{ID: IDUntrusted, Layer: signal.LayerBehavior, DefaultWeight: 3.0, Category: signal.CatAutomationTool,
		Description: "Input events dispatched by script (isTrusted=false); ignored in the beacon phase"},
	{ID: IDSeq, Layer: signal.LayerBehavior, DefaultWeight: 2.0, Category: signal.CatAutomationTool,
		Description: "Impossible input event sequence (e.g. click without pointerdown/up, mouseup before mousedown)"},
	{ID: IDLinear, Layer: signal.LayerBehavior, DefaultWeight: 1.5, Category: signal.CatAutomationTool,
		Description: "Pointer path is a perfectly straight line at constant speed or in equal steps (>= 8 samples, >= 150 px)"},
	{ID: IDSynthetic, Layer: signal.LayerBehavior, DefaultWeight: 1.5, Category: signal.CatAutomationTool,
		Description: "Pointer path is programmatic interpolation: equal steps, no turning, no coalesced samples (>= 15 samples; timing independent)"},
	{ID: IDTeleport, Layer: signal.LayerBehavior, DefaultWeight: 1.2, Category: signal.CatAutomationTool,
		Description: "Pointer jumps between distant positions without intermediate moves (>= 3); weak: remote desktops do this too"},
	{ID: IDUncoalesced, Layer: signal.LayerBehavior, DefaultWeight: 0.8, Category: signal.CatAutomationTool,
		Description: "Pointer moves carry no coalesced samples over a long path (synthetic CDP moves); weak"},
	{ID: IDCentered, Layer: signal.LayerBehavior, DefaultWeight: 1.0, Category: signal.CatAutomationTool,
		Description: "Every click lands on the exact centre of its target (>= 2 clicks, full strength at >= 3)"},
	{ID: IDKeysUniform, Layer: signal.LayerBehavior, DefaultWeight: 1.5, Category: signal.CatAutomationTool,
		Description: "Keystroke dwell and flight times are nearly constant (>= 8 keys)"},
	{ID: IDMotion, Layer: signal.LayerBehavior, DefaultWeight: 1.2, Category: signal.CatAutomationTool,
		Description: "Device-motion sensors report an exactly static signal (emulated sensors)"},
	{ID: IDDrag, Layer: signal.LayerBehavior, DefaultWeight: 2.5, Category: signal.CatAutomationTool,
		Description: "Puzzle drag is a straight constant-speed line or instantaneous; only when a drag exists"},
	{ID: IDNatural, Layer: signal.LayerBehavior, DefaultWeight: -1.0,
		Description: "Natural, varied pointer / touch / keyboard input; never emitted together with an L6 suspicion"},
}

// Defs returns the signal Defs (used by the catalogue generator).
func Defs() []signal.Def { return append([]signal.Def(nil), defs...) }

type collector struct{}

// New returns the L6 behaviour collector.
func New() signal.Collector { return collector{} }

func (collector) Name() string        { return "l6behavior" }
func (collector) Layer() signal.Layer { return signal.LayerBehavior }
func (collector) Defs() []signal.Def  { return Defs() }
func (collector) Inline() bool        { return true }
func (collector) Phases() []signal.Phase {
	return []signal.Phase{signal.PhaseSensor, signal.PhaseChallenge, signal.PhaseBeacon}
}

func clamp01(x float64) float64 {
	if x < 0 {
		return 0
	}
	if x > 1 {
		return 1
	}
	return x
}

// Collect implements signal.Collector. It never fails.
func (collector) Collect(_ context.Context, rc *signal.RequestContext) ([]signal.Signal, error) {
	if rc == nil || rc.Behavior == nil {
		return nil, nil
	}
	b := rc.Behavior
	beacon := rc.Phase == signal.PhaseBeacon
	var buf [11]signal.Signal // stack buffer; the result is copied to an exact-size slice
	out := buf[:0]
	add := func(id string, score, conf float64, detail string) {
		out = append(out, signal.Signal{ID: id, Layer: signal.LayerBehavior, Score: clamp01(score), Confidence: conf, Detail: detail})
	}

	if e := b.Events; e != nil && !beacon && e.Untrusted > 0 {
		n := e.Untrusted + e.Trusted
		frac := 1.0
		if n > 0 {
			frac = float64(e.Untrusted) / float64(n)
		}
		add(IDUntrusted, 0.5+0.5*frac, 0.9, "script-dispatched input events")
	}
	if s := b.Seq; s != nil && ((s.OK != nil && !*s.OK) || s.Violations > 0) {
		v := max(1, s.Violations)
		add(IDSeq, 0.5+0.25*float64(v-1)+0.25, 0.8, "impossible input event sequence")
	}

	touch := b.Touch != nil && b.Touch.N > 0
	if p := b.Pointer; p != nil {
		if !touch && p.N >= LinearMinPoints && p.PathLen >= LinearMinPathLen && p.Straightness >= LinearStraight {
			sc := -1.0
			if p.SpeedCv <= LinearSpeedCv {
				sc = 1 - p.SpeedCv/LinearSpeedCv*0.4
			}
			if p.StepCv != nil && *p.StepCv <= LinearStepCv {
				sc = max(sc, 1-*p.StepCv/LinearStepCv*0.4)
			}
			if sc >= 0 {
				add(IDLinear, sc, 0.7, "straight constant-speed pointer path")
			}
		}
		if !touch && p.N >= SyntheticMinN && p.Coalesced > 0 && p.Coalesced <= UncoalescedMax &&
			p.StepCv != nil && *p.StepCv <= SyntheticStepCv && p.TurnMax != nil && *p.TurnMax <= SyntheticTurnMax {
			add(IDSynthetic, 1, 0.6, "interpolated pointer path (equal steps, no turning)")
		}
		if p.Teleports >= TeleportMin {
			add(IDTeleport, 0.5+0.1*float64(p.Teleports-TeleportMin), 0.6, "pointer teleports")
		}
		if !touch && p.N >= UncoalescedMinN && p.Coalesced > 0 && p.Coalesced <= UncoalescedMax && p.PathLen >= LinearMinPathLen {
			add(IDUncoalesced, 1, 0.5, "no coalesced pointer samples")
		}
	}
	if c := b.Clicks; c != nil && len(c.CenterDist) >= CenteredMinClicks {
		all := true
		for _, d := range c.CenterDist {
			if d > CenteredDist {
				all = false
				break
			}
		}
		if all {
			sc := 0.5
			if len(c.CenterDist) >= 3 {
				sc = 1
			}
			add(IDCentered, sc, 0.7, "clicks on exact target centre")
		}
	}
	if k := b.Keys; k != nil && k.N >= KeysMinN && k.DwellCv < KeysCv && k.FlightCv < KeysCv {
		add(IDKeysUniform, 1, 0.7, "uniform keystroke timing")
	}
	if m := b.Motion; m != nil && m.Available && m.Samples >= MotionMinSamples && m.Noise <= MotionNoise {
		add(IDMotion, 1, 0.5, "static device-motion signal")
	}
	if d := b.Drag; d != nil && d.N >= DragMinN {
		sc := 0.0
		switch {
		case d.PathLen >= DragMinPath && d.DurMs > 0 && d.DurMs <= DragInstantMs:
			sc = 1
		case d.Straightness >= LinearStraight && d.SpeedCv <= LinearSpeedCv && d.Overshoots == 0:
			sc = 0.9
		}
		if sc > 0 {
			add(IDDrag, sc, 0.8, "robotic puzzle drag")
		}
	}

	if len(out) == 0 && natural(b, beacon) {
		add(IDNatural, 1, 0.6, "natural input")
	}
	if len(out) == 0 {
		return nil, nil
	}
	return append([]signal.Signal(nil), out...), nil
}

// natural reports varied, human-looking input. Several independent aspects are
// needed so that a single noisy bot trajectory does not earn trust; the
// Behavior must also be free of untrusted events and sequence violations.
func natural(b *signal.Behavior, beacon bool) bool {
	if e := b.Events; e != nil && (e.Untrusted > 0 && !beacon) {
		return false
	}
	if b.Seq != nil && b.Seq.OK != nil && !*b.Seq.OK {
		return false
	}
	if p := b.Pointer; p != nil && p.N >= NaturalMinPoints && p.Teleports == 0 &&
		p.Straightness > 0.3 && p.Straightness < 0.985 && p.SpeedCv >= 0.25 && p.AccelCv >= 0.3 && p.CurvatureEntropy >= 0.8 {
		return true
	}
	if t := b.Touch; t != nil && t.N >= 5 && (t.RadiusVar > 0 || t.ForceVar > 0) {
		return b.Events == nil || b.Events.Trusted >= 5
	}
	if k := b.Keys; k != nil && k.N >= KeysMinN && k.DwellCv >= 0.15 && k.FlightCv >= 0.25 {
		return true
	}
	return false
}
