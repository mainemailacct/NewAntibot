// Package model is a pure-Go evaluator of XGBoost JSON models (binary:logistic, gbtree) implementing
// engine.Model (architecture 16.5). It has no cgo and Predict does not allocate in steady state.
//
// The model file is the XGBoost JSON dump (Booster.save_model("model.json")). Features are addressed by
// name: learner.feature_names must be present and every split index refers to that list. Missing features
// (absent from the map or NaN) follow each node's default direction, exactly like XGBoost. Probability
// calibration is baked into the leaves/base score by the training pipeline, so the margin returned by
// Predict is already the calibrated log-odds logit(p).
package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
)

// Model is an immutable, goroutine-safe XGBoost forest.
type Model struct {
	version  string
	features []string
	base     float64 // base margin = logit(base_score)
	nodes    []node
	roots    []int32
	pool     sync.Pool
}

type node struct {
	feat  int32   // feature index, -1 for a leaf
	cond  float32 // split threshold, or the leaf value when feat < 0
	left  int32   // absolute index of the left child (taken when value < cond)
	right int32   // absolute index of the right child
	def   int32   // child taken when the feature is missing
}

// Version returns the model version given to Parse.
func (m *Model) Version() string { return m.version }

// Name implements engine.Model; it is the model version.
func (m *Model) Name() string { return m.version }

// Features returns the ordered feature names the model was trained on.
func (m *Model) Features() []string { return append([]string(nil), m.features...) }

// NumTrees returns the number of trees.
func (m *Model) NumTrees() int { return len(m.roots) }

type rawFile struct {
	Learner struct {
		FeatureNames []string `json:"feature_names"`
		Objective    struct {
			Name string `json:"name"`
		} `json:"objective"`
		Param struct {
			BaseScore  json.RawMessage `json:"base_score"`
			NumFeature string          `json:"num_feature"`
			NumClass   string          `json:"num_class"`
		} `json:"learner_model_param"`
		Booster struct {
			Name  string `json:"name"`
			Model struct {
				Trees []rawTree `json:"trees"`
			} `json:"model"`
		} `json:"gradient_booster"`
	} `json:"learner"`
}

type rawTree struct {
	Left       []int32   `json:"left_children"`
	Right      []int32   `json:"right_children"`
	SplitIdx   []int32   `json:"split_indices"`
	SplitCond  []float32 `json:"split_conditions"`
	DefaultL   []int     `json:"default_left"`
	SplitType  []int     `json:"split_type"`
	Categories []int     `json:"categories"`
}

// Parse builds a Model from XGBoost JSON bytes; version labels it (engine.Model.Name).
func Parse(data []byte, version string) (*Model, error) {
	var f rawFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("model: parse json: %w", err)
	}
	l := &f.Learner
	if n := l.Objective.Name; n != "binary:logistic" {
		return nil, fmt.Errorf("model: unsupported objective %q (want binary:logistic)", n)
	}
	if b := l.Booster.Name; b != "gbtree" {
		return nil, fmt.Errorf("model: unsupported booster %q (want gbtree)", b)
	}
	if len(l.FeatureNames) == 0 {
		return nil, errors.New("model: feature_names missing (train with named features)")
	}
	if nc := l.Param.NumClass; nc != "" && nc != "0" && nc != "1" {
		return nil, fmt.Errorf("model: unsupported num_class %s", nc)
	}
	bs, err := parseBaseScore(l.Param.BaseScore)
	if err != nil {
		return nil, err
	}
	if !(bs > 0 && bs < 1) {
		return nil, fmt.Errorf("model: base_score %v out of (0,1)", bs)
	}
	trees := l.Booster.Model.Trees
	if len(trees) == 0 {
		return nil, errors.New("model: no trees")
	}
	m := &Model{version: version, features: l.FeatureNames, base: math.Log(bs / (1 - bs))}
	m.roots = make([]int32, 0, len(trees))
	nf := int32(len(l.FeatureNames))
	for ti := range trees {
		t := &trees[ti]
		n := len(t.Left)
		if n == 0 || len(t.Right) != n || len(t.SplitIdx) != n || len(t.SplitCond) != n || len(t.DefaultL) != n {
			return nil, fmt.Errorf("model: tree %d has inconsistent arrays", ti)
		}
		for _, st := range t.SplitType {
			if st != 0 {
				return nil, fmt.Errorf("model: tree %d uses categorical splits (unsupported)", ti)
			}
		}
		off := int32(len(m.nodes))
		m.roots = append(m.roots, off)
		for i := 0; i < n; i++ {
			nd := node{feat: -1, cond: t.SplitCond[i]}
			if t.Left[i] >= 0 {
				if t.Right[i] < 0 || int(t.Left[i]) >= n || int(t.Right[i]) >= n {
					return nil, fmt.Errorf("model: tree %d node %d has bad children", ti, i)
				}
				if t.SplitIdx[i] < 0 || t.SplitIdx[i] >= nf {
					return nil, fmt.Errorf("model: tree %d node %d split index %d out of range", ti, i, t.SplitIdx[i])
				}
				nd.feat = t.SplitIdx[i]
				nd.left, nd.right = off+t.Left[i], off+t.Right[i]
				nd.def = nd.right
				if t.DefaultL[i] != 0 {
					nd.def = nd.left
				}
			}
			m.nodes = append(m.nodes, nd)
		}
	}
	nfeat := len(m.features)
	m.pool.New = func() any { b := make([]float32, nfeat); return &b }
	return m, nil
}

func parseBaseScore(raw json.RawMessage) (float64, error) {
	s := strings.TrimSpace(string(raw))
	s = strings.Trim(s, `"[] `)
	if s == "" {
		return 0, errors.New("model: base_score missing")
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, fmt.Errorf("model: base_score %q: %w", s, err)
	}
	return v, nil
}

// Margin returns the raw margin (= log-odds logit(p)) for the dense feature vector x
// (len(x) == len(Features()); NaN = missing).
func (m *Model) Margin(x []float32) float64 {
	sum := m.base
	nodes := m.nodes
	for _, r := range m.roots {
		i := r
		for {
			nd := &nodes[i]
			if nd.feat < 0 {
				sum += float64(nd.cond)
				break
			}
			v := x[nd.feat]
			switch {
			case v != v: // NaN: missing
				i = nd.def
			case v < nd.cond:
				i = nd.left
			default:
				i = nd.right
			}
		}
	}
	return sum
}

// Predict implements engine.Model: it returns the calibrated log-odds logit(p) of "bot" for the
// feature map (signal ID -> Score*Confidence). Absent features are missing values.
func (m *Model) Predict(features map[string]float64) (float64, error) {
	bp := m.pool.Get().(*[]float32)
	x := *bp
	for i, name := range m.features {
		if v, ok := features[name]; ok && !math.IsNaN(v) {
			x[i] = float32(v)
		} else {
			x[i] = float32(math.NaN())
		}
	}
	z := m.Margin(x)
	m.pool.Put(bp)
	if math.IsNaN(z) || math.IsInf(z, 0) {
		return 0, errors.New("model: non-finite margin")
	}
	return z, nil
}

// Dense converts a feature map to the model's dense vector (for tests and tools).
func (m *Model) Dense(features map[string]float64) []float32 {
	x := make([]float32, len(m.features))
	for i, name := range m.features {
		if v, ok := features[name]; ok && !math.IsNaN(v) {
			x[i] = float32(v)
		} else {
			x[i] = float32(math.NaN())
		}
	}
	return x
}
