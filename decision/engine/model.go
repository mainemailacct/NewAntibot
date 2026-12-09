package engine

import (
	"errors"
	"fmt"
	"math"
)

// ModelContributionID is the contribution ID of the ML adjustment in explanations (architecture 16.5).
const ModelContributionID = "ml.model"

// ModelAdjustLimit bounds the ML log-odds adjustment: adj = clamp(logit(p) - z_rule, -3, +3).
const ModelAdjustLimit = 3.0

// VersionedModel is an optional Model extension that returns the log-odds together with the version
// of the model that produced them, so a hot-swapping registry never mixes a score with another
// version's name.
type VersionedModel interface {
	Model
	PredictVersioned(features map[string]float64) (logOdds float64, version string, err error)
}

// modelAdjust runs the model for a rule log-odds zRule and returns the clamped adjustment and the
// model version. The model's output is the absolute log-odds logit(p).
func (e *engine) modelAdjust(features map[string]float64, zRule float64) (adj float64, version string, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("model panic: %v", r)
		}
	}()
	var logit float64
	if vm, ok := e.cfg.Model.(VersionedModel); ok {
		logit, version, err = vm.PredictVersioned(features)
	} else {
		logit, err = e.cfg.Model.Predict(features)
		version = e.cfg.Model.Name()
	}
	if err != nil {
		return 0, version, err
	}
	if math.IsNaN(logit) || math.IsInf(logit, 0) {
		return 0, version, errors.New("model returned non-finite value")
	}
	adj = logit - zRule
	if adj > ModelAdjustLimit {
		adj = ModelAdjustLimit
	} else if adj < -ModelAdjustLimit {
		adj = -ModelAdjustLimit
	}
	return adj, version, nil
}
