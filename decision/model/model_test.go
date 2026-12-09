package model

import (
	"bufio"
	"encoding/json"
	"math"
	"os"
	"testing"
)

type goldenRow struct {
	Input    map[string]*float64 `json:"input"`
	OnnxProb float64             `json:"onnxProb"`
	Margin   float64             `json:"margin"`
}

func loadFixture(t testing.TB) (*Model, []goldenRow) {
	t.Helper()
	raw, err := os.ReadFile("testdata/model.json")
	if err != nil {
		t.Fatal(err)
	}
	m, err := Parse(raw, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open("testdata/golden.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var rows []goldenRow
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var r goldenRow
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, r)
	}
	return m, rows
}

func toMap(in map[string]*float64) map[string]float64 {
	out := make(map[string]float64, len(in))
	for k, v := range in {
		if v != nil {
			out[k] = *v
		}
	}
	return out
}

// TestGoldenParity checks the Go evaluator against XGBoost margins and ONNX Runtime probabilities.
func TestGoldenParity(t *testing.T) {
	m, rows := loadFixture(t)
	if len(rows) < 500 {
		t.Fatalf("golden has %d rows, want >= 500", len(rows))
	}
	if m.NumTrees() < 200 {
		t.Fatalf("fixture has %d trees", m.NumTrees())
	}
	var maxMargin, maxProb float64
	for i, r := range rows {
		z, err := m.Predict(toMap(r.Input))
		if err != nil {
			t.Fatal(err)
		}
		dm := math.Abs(z - r.Margin)
		dp := math.Abs(1/(1+math.Exp(-z)) - r.OnnxProb)
		maxMargin, maxProb = math.Max(maxMargin, dm), math.Max(maxProb, dp)
		// XGBoost's own margin is a float32 sum: beyond |margin| > 8 its resolution (~1e-6 per ulp, accumulating
		// over 200 trees) is the limit, so the margin comparison is enforced in the practical range only;
		// the probability comparison against ONNX Runtime is enforced on every row.
		if (dm >= 1e-5 && math.Abs(r.Margin) <= 8) || dp >= 1e-5 {
			t.Fatalf("row %d: go=%v xgb margin=%v (d=%g) onnx p=%v (dp=%g)", i, z, r.Margin, dm, r.OnnxProb, dp)
		}
	}
	t.Logf("rows=%d max|margin delta|=%.3g max|prob delta|=%.3g", len(rows), maxMargin, maxProb)
}

func TestMissingFollowsDefault(t *testing.T) {
	m, _ := loadFixture(t)
	a, err := m.Predict(map[string]float64{})
	if err != nil {
		t.Fatal(err)
	}
	nan := map[string]float64{}
	for _, f := range m.Features() {
		nan[f] = math.NaN()
	}
	b, _ := m.Predict(nan)
	if a != b {
		t.Fatalf("absent %v != NaN %v", a, b)
	}
}

func TestParseErrors(t *testing.T) {
	for name, doc := range map[string]string{
		"not json":  `{`,
		"objective": `{"learner":{"objective":{"name":"reg:squarederror"}}}`,
		"no names":  `{"learner":{"objective":{"name":"binary:logistic"},"gradient_booster":{"name":"gbtree"}}}`,
		"no trees": `{"learner":{"feature_names":["a"],"objective":{"name":"binary:logistic"},
			"learner_model_param":{"base_score":"[5E-1]"},"gradient_booster":{"name":"gbtree","model":{"trees":[]}}}}`,
		"bad split": `{"learner":{"feature_names":["a"],"objective":{"name":"binary:logistic"},
			"learner_model_param":{"base_score":"[5E-1]"},"gradient_booster":{"name":"gbtree","model":{"trees":[
			{"left_children":[1,-1,-1],"right_children":[2,-1,-1],"split_indices":[5,0,0],"split_conditions":[0.5,1,2],"default_left":[0,0,0]}]}}}}`,
	} {
		if _, err := Parse([]byte(doc), "v"); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

// TestTinyHandBuilt verifies split semantics (strict <, default direction) on a hand-written stump.
func TestTinyHandBuilt(t *testing.T) {
	doc := `{"learner":{"feature_names":["a"],"objective":{"name":"binary:logistic"},
		"learner_model_param":{"base_score":"[5E-1]","num_class":"0"},
		"gradient_booster":{"name":"gbtree","model":{"trees":[
		{"left_children":[1,-1,-1],"right_children":[2,-1,-1],"split_indices":[0,0,0],"split_conditions":[0.5,-1,2],"default_left":[1,0,0]}]}}}}`
	m, err := Parse([]byte(doc), "tiny")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		in   map[string]float64
		want float64
	}{{map[string]float64{"a": 0.49}, -1}, {map[string]float64{"a": 0.5}, 2}, {map[string]float64{}, -1}} {
		if got, _ := m.Predict(c.in); got != c.want {
			t.Errorf("%v: got %v want %v", c.in, got, c.want)
		}
	}
	if m.Name() != "tiny" || m.Version() != "tiny" {
		t.Fatal("name")
	}
}

// BenchmarkPredict measures Predict on the 200-tree depth-6 fixture (budget < 20 us, 0 allocs).
func BenchmarkPredict(b *testing.B) {
	m, rows := loadFixture(b)
	in := toMap(rows[0].Input)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := m.Predict(in); err != nil {
			b.Fatal(err)
		}
	}
}

// TestPredictNoAlloc guards the allocation-free steady state.
func TestPredictNoAlloc(t *testing.T) {
	m, rows := loadFixture(t)
	in := toMap(rows[0].Input)
	if n := testing.AllocsPerRun(200, func() { _, _ = m.Predict(in) }); n > 0 {
		t.Fatalf("Predict allocates %v per call", n)
	}
}

// BenchmarkMargin measures the tree walk alone (dense input).
func BenchmarkMargin(b *testing.B) {
	m, rows := loadFixture(b)
	x := m.Dense(toMap(rows[0].Input))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = m.Margin(x)
	}
}
