package l2session

import (
	"context"
	"testing"

	"antibot/decision/engine"
	"antibot/decision/signal"
)

func run(t *testing.T, attrs map[string]string) []signal.Signal {
	t.Helper()
	s, err := New().Collect(context.Background(), &signal.RequestContext{Attrs: attrs})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func ids(s []signal.Signal) map[string]bool {
	m := map[string]bool{}
	for _, x := range s {
		m[x.ID] = true
	}
	return m
}

func TestSignals(t *testing.T) {
	cases := []struct {
		name  string
		attrs map[string]string
		want  []string
	}{
		{"nil", nil, nil},
		{"healthy", map[string]string{"subres_js": "seen", "cookie_persisted": "1", "sensor_status": "ok"}, nil},
		{"script", map[string]string{"subres_js": "missing", "cookie_persisted": "1"}, []string{IDScriptMissing}},
		{"cookie", map[string]string{"subres_js": "seen", "cookie_persisted": "0"}, []string{IDCookieNotStored}},
		{"both", map[string]string{"subres_js": "missing", "cookie_persisted": "0", "sensor_status": "ok"}, []string{IDScriptMissing, IDCookieNotStored}},
		{"nojs", map[string]string{"subres_js": "missing", "cookie_persisted": "0", "sensor_status": "nojs"}, nil},
		{"invalid", map[string]string{"subres_js": "missing", "sensor_status": "invalid"}, nil},
		{"error", map[string]string{"cookie_persisted": "0", "sensor_status": "error"}, nil},
		{"nowebcrypto", map[string]string{"cookie_persisted": "0", "sensor_status": "no_webcrypto"}, []string{IDCookieNotStored}},
	}
	for _, c := range cases {
		got := ids(run(t, c.attrs))
		if len(got) != len(c.want) {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
		for _, w := range c.want {
			if !got[w] {
				t.Errorf("%s: missing %s", c.name, w)
			}
		}
	}
	if s, _ := New().Collect(context.Background(), nil); s != nil {
		t.Fatal("nil rc")
	}
}

func TestMetaAndWeights(t *testing.T) {
	c := New()
	pc := c.(signal.PhasedCollector)
	if c.Name() != "l2session" || c.Layer() != signal.LayerHTTP || len(c.Defs()) != 2 || len(Defs()) != 2 || len(pc.Phases()) != 1 {
		t.Fatal("meta")
	}
	if !signal.RunsIn(c, signal.PhaseSensor) || signal.RunsIn(c, signal.PhaseRequest) {
		t.Fatal("phases")
	}
}

// A missing cookie / script alone, or both, must stay under the balanced
// Challenge threshold (and so far below Bot) even in strict-ish L2 context.
func TestFPGuardrail(t *testing.T) {
	e, err := engine.New(engine.Config{}, nil, New())
	if err != nil {
		t.Fatal(err)
	}
	for _, attrs := range []map[string]string{
		{"cookie_persisted": "0"}, {"subres_js": "missing"}, {"cookie_persisted": "0", "subres_js": "missing"},
	} {
		d := e.Decide(context.Background(), &signal.RequestContext{Phase: signal.PhaseSensor, Attrs: attrs}, engine.Policy{Mode: engine.ModeBalanced})
		if d.Action != engine.ActionAllow || d.Risk >= 45 {
			t.Errorf("%v: %v risk %.1f", attrs, d.Action, d.Risk)
		}
	}
}
