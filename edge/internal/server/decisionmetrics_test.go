package server

import (
	"context"
	"encoding/json"
	"os"
	"strconv"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"antibot/decision/engine"
	"antibot/decision/signal"
)

type catalogEntry struct {
	ID    string `json:"id"`
	Layer int    `json:"layer"`
}

func loadCatalog(t *testing.T) []catalogEntry {
	t.Helper()
	b, err := os.ReadFile("../../../contracts/signal-catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	var c []catalogEntry
	if err := json.Unmarshal(b, &c); err != nil || len(c) == 0 {
		t.Fatalf("catalog: %v (%d entries)", err, len(c))
	}
	return c
}

// TestSignalMetricsCardinality: whatever traffic is seen, ab_signal_hits_total series are bounded by
// catalogue signals x phases and ab_decisions_total by phase x action x mode; every label comes from a fixed set.
func TestSignalMetricsCardinality(t *testing.T) {
	cat := loadCatalog(t)
	byID := map[string]int{}
	for _, c := range cat {
		byID[c.ID] = c.Layer
	}
	m := NewMetrics()
	phases := []signal.Phase{"", signal.PhaseRequest, signal.PhaseSensor, signal.PhaseChallenge, signal.PhaseBeacon, "bogus-phase"}
	actions := []engine.Action{engine.ActionAllow, engine.ActionChallenge, engine.ActionBlock, engine.ActionDeceive, engine.ActionWhitelist, "weird"}
	modes := []engine.Mode{engine.ModeStrict, engine.ModeBalanced, engine.ModePermissive, "", "x"}
	for r := 0; r < 3; r++ {
		for _, ph := range phases {
			for _, a := range actions {
				for _, mo := range modes {
					d := engine.Decision{Phase: ph, Action: a}
					for _, c := range cat {
						d.Contributions = append(d.Contributions, engine.Contribution{SignalID: c.ID, Layer: signal.Layer(c.Layer), Points: 1})
					}
					m.ObserveDecision(&d, mo)
				}
			}
		}
	}
	mfs, err := m.Reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	okPhase := map[string]bool{"request": true, "sensor": true, "challenge": true, "beacon": true, "other": true}
	okAction := map[string]bool{"ALLOW": true, "CHALLENGE": true, "BLOCK": true, "DECEIVE": true, "WHITELIST": true, "other": true}
	okMode := map[string]bool{"strict": true, "balanced": true, "permissive": true, "other": true}
	var hits, decs int
	for _, mf := range mfs {
		for _, mt := range mf.Metric {
			l := map[string]string{}
			for _, lp := range mt.Label {
				l[lp.GetName()] = lp.GetValue()
			}
			switch mf.GetName() {
			case "ab_signal_hits_total":
				hits++
				layer, ok := byID[l["signal"]]
				if !ok || l["layer"] != strconv.Itoa(layer) || !okPhase[l["phase"]] {
					t.Fatalf("label outside catalogue: %v", l)
				}
			case "ab_decisions_total":
				decs++
				if !okPhase[l["phase"]] || !okAction[l["action"]] || !okMode[l["mode"]] {
					t.Fatalf("decision label outside enums: %v", l)
				}
			}
		}
	}
	if bound := len(cat) * len(okPhase); hits == 0 || hits > bound {
		t.Fatalf("signal series = %d, bound %d", hits, bound)
	}
	if bound := len(okPhase) * len(okAction) * len(okMode); decs == 0 || decs > bound {
		t.Fatalf("decision series = %d, bound %d", decs, bound)
	}
}

func TestMetricsEngineCounts(t *testing.T) {
	m := NewMetrics()
	inner := engineFunc(func(context.Context, *signal.RequestContext, engine.Policy) engine.Decision {
		return engine.Decision{Phase: signal.PhaseSensor, Action: engine.ActionChallenge,
			Contributions: []engine.Contribution{{SignalID: "l1.asn.datacenter", Layer: 1, Points: 2}}}
	})
	e := WithDecisionMetrics(inner, m)
	e.Decide(context.Background(), &signal.RequestContext{}, engine.Policy{Mode: engine.ModeStrict})
	if v := testutil.ToFloat64(m.decisions.WithLabelValues("sensor", "CHALLENGE", "strict")); v != 1 {
		t.Fatalf("decisions = %v", v)
	}
	if v := testutil.ToFloat64(m.signalHits.WithLabelValues("1", "l1.asn.datacenter", "sensor")); v != 1 {
		t.Fatalf("hits = %v", v)
	}
}

type engineFunc func(context.Context, *signal.RequestContext, engine.Policy) engine.Decision

func (f engineFunc) Decide(ctx context.Context, rc *signal.RequestContext, p engine.Policy) engine.Decision {
	return f(ctx, rc, p)
}
