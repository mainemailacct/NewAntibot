package engine_test

import (
	"math"

	"antibot/decision/engine/enginetest"
)

func mathLogit(p float64) float64 { return math.Log(p / (1 - p)) }
func nan() float64                { return math.NaN() }
func abs(v float64) float64       { return math.Abs(v) }

var _ = enginetest.ErrFake
