package engine_test

import (
	"antibot/decision/model"
	"context"
	"errors"
	"os"
	"reflect"
	"testing"
	"time"

	"antibot/decision/engine"
	"antibot/decision/signal"
)

// versioned is a fakeModel that also implements engine.VersionedModel.
type versioned struct{ fakeModel }

func (m *versioned) PredictVersioned(f map[string]float64) (float64, string, error) {
	v, err := m.Predict(f)
	return v, "v-versioned", err
}

func decideWith(t *testing.T, m engine.Model, mode engine.ModelMode) engine.Decision {
	t.Helper()
	defs := []signal.Def{def("l1.a", 1, 1, signal.CatDatacenter)}
	e := mustNew(t, engine.Config{Model: m}, nil, fc("c", defs, sig("l1.a", 1, 1)))
	return e.Decide(context.Background(), rc(), engine.Policy{ModelMode: mode})
}

func TestModelActive(t *testing.T) {
	// z_rule = -3 + 1 = -2; model logit 0.5 => adj +2.5 (within the clamp).
	m := &fakeModel{v: 0.5}
	d := decideWith(t, m, engine.ModelActive)
	if d.LogOdds != 0.5 || !d.ModelApplied || d.ModelLogOdds != 2.5 || d.ModelVersion != "fm" || len(d.Degraded) != 0 {
		t.Fatalf("%+v", d)
	}
	if m.seen["l1.a"] != 1 {
		t.Fatal("model did not receive the feature vector")
	}
	found := false
	for _, c := range d.Contributions {
		if c.SignalID == engine.ModelContributionID {
			found = true
			if c.Points != 2.5 {
				t.Fatalf("contribution %+v", c)
			}
		}
	}
	if !found {
		t.Fatal("ml.model contribution missing")
	}
	for i := 1; i < len(d.Contributions); i++ {
		if abs(d.Contributions[i-1].Points) < abs(d.Contributions[i].Points) {
			t.Fatal("contributions not sorted")
		}
	}
	if d.Category != signal.CatDatacenter {
		t.Fatalf("category %q", d.Category)
	}
}

func TestModelClamp(t *testing.T) {
	d := decideWith(t, &fakeModel{v: 9}, engine.ModelActive)
	if d.ModelLogOdds != 3 || d.LogOdds != 1 {
		t.Fatalf("+clamp %+v", d)
	}
	d = decideWith(t, &fakeModel{v: -9}, engine.ModelActive)
	if d.ModelLogOdds != -3 || d.LogOdds != -5 {
		t.Fatalf("-clamp %+v", d)
	}
}

func TestModelShadow(t *testing.T) {
	d := decideWith(t, &fakeModel{v: 0.5}, engine.ModelShadow)
	if d.ModelApplied || d.LogOdds != -2 || d.ModelLogOdds != 2.5 || d.ModelVersion != "fm" {
		t.Fatalf("%+v", d)
	}
	for _, c := range d.Contributions {
		if c.SignalID == engine.ModelContributionID {
			t.Fatal("shadow must not add a contribution")
		}
	}
}

func TestModelOff(t *testing.T) {
	m := &fakeModel{v: 5}
	for _, mode := range []engine.ModelMode{"", engine.ModelOff} {
		d := decideWith(t, m, mode)
		if d.LogOdds != -2 || d.ModelApplied || d.ModelVersion != "" || d.ModelLogOdds != 0 || m.seen != nil {
			t.Fatalf("mode %q: %+v", mode, d)
		}
	}
}

func TestModelErrorDegrades(t *testing.T) {
	for name, m := range map[string]*fakeModel{
		"err": {err: errors.New("x"), v: 9}, "panic": {pan: true}, "nan": {v: nan()},
	} {
		for _, mode := range []engine.ModelMode{engine.ModelShadow, engine.ModelActive} {
			d := decideWith(t, m, mode)
			if d.LogOdds != -2 || d.ModelApplied || d.ModelLogOdds != 0 || !reflect.DeepEqual(d.Degraded, []string{"model"}) {
				t.Fatalf("%s/%s %+v", name, mode, d)
			}
		}
	}
}

func TestModelVersioned(t *testing.T) {
	d := decideWith(t, &versioned{fakeModel{v: 0.5}}, engine.ModelActive)
	if d.ModelVersion != "v-versioned" {
		t.Fatalf("%+v", d)
	}
}

// BenchmarkDecideModelActive: 12 signal collectors plus the 200-tree depth-6 fixture model in active mode
// (budget < 50us per Decide; compare with BenchmarkDecide for the model's share).
func BenchmarkDecideModelActive(b *testing.B) {
	raw, err := os.ReadFile("../model/testdata/model.json")
	if err != nil {
		b.Fatal(err)
	}
	m, err := model.Parse(raw, "bench")
	if err != nil {
		b.Fatal(err)
	}
	var cols []signal.Collector
	for i, name := range m.Features() {
		if i%4 != 0 {
			continue
		}
		cols = append(cols, fc("c"+name, []signal.Def{def(name, signal.Layer(i%8+1), 0.5, signal.CatProxy)}, sig(name, 0.5, 0.9)))
	}
	e := mustNew(b, engine.Config{Model: m, CollectorTimeout: 5 * time.Second}, nil, cols...)
	r := rc()
	ctx := context.Background()
	for _, mm := range []engine.ModelMode{engine.ModelOff, engine.ModelActive} {
		p := engine.Policy{Mode: engine.ModeBalanced, ModelMode: mm}
		b.Run("model-"+string(mm), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if d := e.Decide(ctx, r, p); len(d.Degraded) != 0 {
					b.Fatal("degraded", d.Degraded)
				}
			}
		})
	}
}
