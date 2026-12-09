package engine_test

import (
	"context"
	"strings"
	"testing"

	"antibot/decision/engine"
	"antibot/decision/signal"
)

// Escalation floor (architecture 16.1 step 2a): table over mode x phase x challenge type x outcome.
func TestEscalationFloor(t *testing.T) {
	const cdp = "l3.auto.cdp"
	reg := regWith(
		def(cdp, 3, 2.0, signal.CatAutomationTool),
		def("l3.other.x", 3, 0.5, signal.CatAutomationTool),
		def("l1.allow.v", 1, -1.0, signal.CatVerifiedAgent),
		def("l1.bot.v", 1, 1.0, signal.CatAutomationTool),
		def("l3.trust.t", 3, -1.5, signal.CatNone),
		def("l2.big.b", 2, 4.0, signal.CatAutomationTool),
		def("l5.big.b", 5, 4.0, signal.CatAutomationTool),
	)
	sg := func(id string, s float64) signal.Signal { return signal.Signal{ID: id, Score: s, Confidence: 1} }
	on := []string{cdp}
	// cdp alone: -3 + 2.0*0.5 = -2 -> risk ~12, below every Challenge threshold.
	cdpLow := []signal.Signal{sg(cdp, 0.5)}
	cases := []struct {
		name    string
		mode    engine.Mode
		phase   signal.Phase
		ct      engine.ChallengeType
		on      []string
		prior   []signal.Signal
		wantAct engine.Action
		wantEsc string
		wantCT  engine.ChallengeType
	}{
		{"balanced sensor pow", engine.ModeBalanced, signal.PhaseSensor, engine.ChallengePoW, on, cdpLow, engine.ActionChallenge, cdp, engine.ChallengePoW},
		{"strict sensor interactive", engine.ModeStrict, signal.PhaseSensor, engine.ChallengeInteractive, on, cdpLow, engine.ActionChallenge, cdp, engine.ChallengeInteractive},
		{"balanced sensor invisible", engine.ModeBalanced, signal.PhaseSensor, engine.ChallengeInvisible, on, cdpLow, engine.ActionChallenge, cdp, engine.ChallengeInvisible},
		{"empty type = invisible", engine.ModeBalanced, signal.PhaseSensor, "", on, cdpLow, engine.ActionChallenge, cdp, engine.ChallengeInvisible},
		{"none never escalates", engine.ModeBalanced, signal.PhaseSensor, engine.ChallengeNone, on, cdpLow, engine.ActionAllow, "", ""},
		{"permissive never escalates", engine.ModePermissive, signal.PhaseSensor, engine.ChallengePoW, on, cdpLow, engine.ActionAllow, "", ""},
		{"request phase never escalates", engine.ModeBalanced, signal.PhaseRequest, engine.ChallengePoW, on, cdpLow, engine.ActionAllow, "", ""},
		{"challenge phase never escalates", engine.ModeBalanced, signal.PhaseChallenge, engine.ChallengePoW, on, cdpLow, engine.ActionAllow, "", ""},
		{"empty list", engine.ModeBalanced, signal.PhaseSensor, engine.ChallengePoW, nil, cdpLow, engine.ActionAllow, "", ""},
		{"other signal", engine.ModeBalanced, signal.PhaseSensor, engine.ChallengePoW, on, []signal.Signal{sg("l3.other.x", 1)}, engine.ActionAllow, "", ""},
		{"zero score", engine.ModeBalanced, signal.PhaseSensor, engine.ChallengePoW, on, []signal.Signal{sg(cdp, 0)}, engine.ActionAllow, "", ""},
		{"veto allow wins", engine.ModeBalanced, signal.PhaseSensor, engine.ChallengePoW, on,
			[]signal.Signal{sg(cdp, 0.5), {ID: "l1.allow.v", Score: 1, Confidence: 1, Veto: signal.VetoAllow}}, engine.ActionAllow, "", ""},
		{"veto bot stays deceive", engine.ModeBalanced, signal.PhaseSensor, engine.ChallengePoW, on,
			[]signal.Signal{sg(cdp, 0.5), {ID: "l1.bot.v", Score: 1, Confidence: 1, Veto: signal.VetoBot}}, engine.ActionDeceive, "", ""},
		{"bot risk stays deceive", engine.ModeBalanced, signal.PhaseSensor, engine.ChallengePoW, on,
			[]signal.Signal{sg(cdp, 1), sg("l2.big.b", 1), sg("l5.big.b", 1)}, engine.ActionDeceive, "", ""},
		{"already challenge unchanged", engine.ModeBalanced, signal.PhaseSensor, engine.ChallengePoW, on,
			[]signal.Signal{sg(cdp, 1), sg("l2.big.b", 0.5)}, engine.ActionChallenge, "", engine.ChallengePoW},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := mustNew(t, engine.Config{Registry: reg}, nil)
			r := rc()
			r.Phase, r.Prior = c.phase, c.prior
			p := engine.Policy{Mode: c.mode, ChallengeType: c.ct, EscalateOn: c.on}
			d := e.Decide(context.Background(), r, p)
			base := p
			base.EscalateOn = nil
			d0 := e.Decide(context.Background(), r, base)
			if d.Action != c.wantAct || d.EscalatedBy != c.wantEsc || d.ChallengeType != c.wantCT {
				t.Fatalf("got action=%s esc=%q ct=%q risk=%.1f, want %s %q %q", d.Action, d.EscalatedBy, d.ChallengeType, d.Risk, c.wantAct, c.wantEsc, c.wantCT)
			}
			if d.Risk != d0.Risk || d.LogOdds != d0.LogOdds || len(d.Contributions) != len(d0.Contributions) || d.VetoedBy != d0.VetoedBy {
				t.Fatal("escalation must not change risk, contributions or vetoes")
			}
			if c.wantEsc != "" && (len(d.Reasons) == 0 || d.Reasons[0] != "escalated by "+c.wantEsc || len(d.Reasons) > 3) {
				t.Fatalf("reasons %v", d.Reasons)
			}
			if c.wantEsc == "" {
				for _, rs := range d.Reasons {
					if strings.HasPrefix(rs, "escalated by") {
						t.Fatalf("unexpected reason %q", rs)
					}
				}
			}
		})
	}
}

func TestEscalationFloorWhitelistUntouched(t *testing.T) {
	reg := regWith(def("l3.auto.cdp", 3, 2.0, signal.CatAutomationTool))
	e := mustNew(t, engine.Config{Registry: reg, Whitelist: allowAll{}}, nil)
	r := rc()
	r.Phase, r.Prior = signal.PhaseSensor, []signal.Signal{{ID: "l3.auto.cdp", Score: 1, Confidence: 1}}
	d := e.Decide(context.Background(), r, engine.Policy{Mode: engine.ModeBalanced, ChallengeType: engine.ChallengePoW, EscalateOn: []string{"l3.auto.cdp"}})
	if d.Action != engine.ActionWhitelist || d.EscalatedBy != "" {
		t.Fatalf("%+v", d)
	}
}
