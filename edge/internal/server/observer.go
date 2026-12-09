package server

import "context"

// Verdicts passed to DeviceObserver.Observe.
const (
	VerdictHuman   = "human"
	VerdictBot     = "bot"
	VerdictUnknown = "unknown"
)

// DeviceObserver receives the outcome of every sensor-phase decision that has a
// device hash. The integration task adapts decision/devhist.Store.Observe to it;
// the default is a no-op. Calls happen on a background worker with a short
// timeout and may be dropped under load (device history is best-effort).
type DeviceObserver interface {
	Observe(ctx context.Context, deviceHash, ipHash, verdict string) error
}

// RiskObserver is an optional extension of DeviceObserver: when the observer
// also implements it, the edge calls ObserveRisk instead of Observe and passes
// the sensor-phase decision risk, so "bot with Risk >= 90 => device flagged"
// (architecture 15.5) works. devhist.Adapter implements both.
type RiskObserver interface {
	ObserveRisk(ctx context.Context, deviceHash, ipHash, verdict string, risk float64) error
}

type noopObserver struct{}

func (noopObserver) Observe(context.Context, string, string, string) error { return nil }
