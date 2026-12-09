// Package enginetest provides reusable fakes for engine and collector tests.
package enginetest

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"time"

	"antibot/decision/signal"
)

// FakeCollector is a configurable signal.Collector.
type FakeCollector struct {
	CName     string
	CLayer    signal.Layer
	CDefs     []signal.Def
	Signals   []signal.Signal
	Delay     time.Duration // sleep before returning
	IgnoreCtx bool          // keep sleeping even after ctx is done
	Err       error
	Panic     any // when non-nil, Collect panics with this value
	calls     atomic.Int32
}

// Name implements signal.Collector.
func (f *FakeCollector) Name() string { return f.CName }

// Layer implements signal.Collector.
func (f *FakeCollector) Layer() signal.Layer { return f.CLayer }

// Defs implements signal.Collector.
func (f *FakeCollector) Defs() []signal.Def { return f.CDefs }

// Calls reports how many times Collect was invoked.
func (f *FakeCollector) Calls() int { return int(f.calls.Load()) }

// Collect implements signal.Collector.
func (f *FakeCollector) Collect(ctx context.Context, _ *signal.RequestContext) ([]signal.Signal, error) {
	f.calls.Add(1)
	if f.Panic != nil {
		panic(f.Panic)
	}
	if f.Delay > 0 {
		if f.IgnoreCtx {
			time.Sleep(f.Delay)
		} else {
			t := time.NewTimer(f.Delay)
			defer t.Stop()
			select {
			case <-t.C:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
	}
	if f.Err != nil {
		return nil, f.Err
	}
	return f.Signals, nil
}

// StaticEnricher copies Enrichment into the request context.
type StaticEnricher struct {
	Enrichment signal.Enrichment
	Err        error
	Panic      any
}

// Enrich implements signal.Enricher.
func (s StaticEnricher) Enrich(_ context.Context, rc *signal.RequestContext) error {
	if s.Panic != nil {
		panic(s.Panic)
	}
	if s.Err != nil {
		return s.Err
	}
	rc.Enrich = s.Enrichment
	return nil
}

// ErrFake is a convenient sentinel error for tests.
var ErrFake = errors.New("enginetest: fake error")

// StaticWhitelist matches a fixed set of prefixes. Prefixes apply to every org
// unless Org is set, in which case only that org (plus nothing else) matches.
type StaticWhitelist struct {
	Prefixes []netip.Prefix
	Org      string // "" = applies to all orgs
}

// Contains implements engine.WhitelistChecker.
func (w StaticWhitelist) Contains(orgID string, ip netip.Addr) bool {
	if w.Org != "" && w.Org != orgID {
		return false
	}
	ip = ip.Unmap()
	for _, p := range w.Prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// PhasedFake is a FakeCollector that also implements signal.PhasedCollector.
type PhasedFake struct {
	*FakeCollector
	PhaseList []signal.Phase
}

// Phases implements signal.PhasedCollector.
func (p PhasedFake) Phases() []signal.Phase { return p.PhaseList }

// InlineFake is a FakeCollector that is sensor-phase only and also implements
// signal.InlineCollector (CPU-only: run without a timeout).
type InlineFake struct {
	*FakeCollector
	PhaseList []signal.Phase
}

// Phases implements signal.PhasedCollector.
func (p InlineFake) Phases() []signal.Phase { return p.PhaseList }

// Inline implements signal.InlineCollector.
func (InlineFake) Inline() bool { return true }
