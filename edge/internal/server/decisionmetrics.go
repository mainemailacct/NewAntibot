package server

import (
	"context"
	"strconv"
	"time"

	"antibot/decision/engine"
	"antibot/decision/signal"
)

// Label values are bounded: layer and signal come from the catalogue (contributions only carry registered
// signals), phase/action/mode are enums folded to "other" when unknown, so the series count can never grow
// with traffic.
func phaseLabel(p signal.Phase) string {
	switch p {
	case signal.PhaseRequest, signal.PhaseSensor, signal.PhaseChallenge, signal.PhaseBeacon:
		return string(p)
	case "":
		return string(signal.PhaseRequest)
	}
	return "other"
}

func actionLabel(a engine.Action) string {
	switch a {
	case engine.ActionAllow, engine.ActionChallenge, engine.ActionBlock, engine.ActionDeceive, engine.ActionWhitelist:
		return string(a)
	}
	return "other"
}

func modeLabel(m engine.Mode) string {
	switch m {
	case engine.ModeStrict, engine.ModeBalanced, engine.ModePermissive:
		return string(m)
	}
	return "other"
}

// ObserveDecision records ab_decisions_total and, for every signal that contributed points,
// ab_signal_hits_total{layer,signal,phase}.
func (m *Metrics) ObserveDecision(d *engine.Decision, mode engine.Mode) {
	ph := phaseLabel(d.Phase)
	m.decisions.WithLabelValues(ph, actionLabel(d.Action), modeLabel(mode)).Inc()
	for i := range d.Contributions {
		c := &d.Contributions[i]
		m.signalHits.WithLabelValues(strconv.Itoa(int(c.Layer)), c.SignalID, ph).Inc()
	}
}

// metricsEngine feeds every decision (all five Decide call sites) into the metrics.
type metricsEngine struct {
	inner engine.Engine
	m     *Metrics
}

func (e metricsEngine) Decide(ctx context.Context, rc *signal.RequestContext, p engine.Policy) engine.Decision {
	t0 := time.Now()
	d := e.inner.Decide(ctx, rc, p)
	e.m.phaseSecs.WithLabelValues(phaseLabel(d.Phase)).Observe(time.Since(t0).Seconds())
	e.m.ObserveDecision(&d, p.Mode)
	return d
}

// WithDecisionMetrics wraps eng so decisions are counted in m.
func WithDecisionMetrics(eng engine.Engine, m *Metrics) engine.Engine {
	return metricsEngine{inner: eng, m: m}
}
