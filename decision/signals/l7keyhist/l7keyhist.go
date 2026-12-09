// Package l7keyhist implements the key-history collector (architecture 16.3,
// 16.9) on top of keyhist: continuity of a persistent device key, a key with a
// bad track record, and one key used from many fingerprints (anti-detect
// profiles that rotate them). It emits nothing without a valid key (kid attr
// with key_status = ok); a Redis error is returned as a collector error so the
// engine degrades, never turned into a signal.
package l7keyhist

import (
	"context"
	"fmt"
	"math"

	"antibot/decision/keyhist"
	"antibot/decision/signal"
)

// Signal IDs.
const (
	IDContinuity = "l7.key.continuity"
	IDBadHistory = "l7.key.bad_history"
	IDFPDrift    = "l7.key.fp_drift"
)

var defs = []signal.Def{
	{ID: IDContinuity, Layer: signal.LayerChallenge, DefaultWeight: -1.2,
		Description: "Returning device key: at least 2 sightings on 2 or more distinct days, human verdicts only (replaces good_history for low-entropy fingerprints)"},
	{ID: IDBadHistory, Layer: signal.LayerChallenge, DefaultWeight: 2.0, Category: signal.CatKnownBad,
		Description: "This device key was repeatedly decided bot"},
	{ID: IDFPDrift, Layer: signal.LayerChallenge, DefaultWeight: 2.0, Category: signal.CatAutomationTool,
		Description: "One device key seen with 3 or more device hashes or 2 or more UA families within 24 h (anti-detect profile rotating fingerprints)"},
}

// Defs returns the signal Defs (used by the catalogue generator).
func Defs() []signal.Def { return append([]signal.Def(nil), defs...) }

// Lookuper is the part of keyhist.Store the collector needs.
type Lookuper interface {
	Lookup(ctx context.Context, kid string) (keyhist.History, error)
}

// Config holds thresholds; zero values take the defaults.
type Config struct {
	ContinuitySightings int64 // human sightings needed (default 2)
	ContinuityDays      int64 // distinct days needed (default 2)
	BadBots             int64 // bot verdicts that make a key "bad" (default 3)
	DriftDevices        int64 // device hashes in 24 h (default 3)
	DriftUAs            int64 // UA families in 24 h (default 2)
}

func (c Config) withDefaults() Config {
	d := func(v *int64, def int64) {
		if *v <= 0 {
			*v = def
		}
	}
	d(&c.ContinuitySightings, 2)
	d(&c.ContinuityDays, 2)
	d(&c.BadBots, 3)
	d(&c.DriftDevices, 3)
	d(&c.DriftUAs, 2)
	return c
}

type collector struct {
	lk  Lookuper
	cfg Config
}

// New returns the key-history collector. With a nil lk it emits nothing.
func New(lk Lookuper, cfg Config) signal.Collector {
	return &collector{lk: lk, cfg: cfg.withDefaults()}
}

func (*collector) Name() string        { return "l7keyhist" }
func (*collector) Layer() signal.Layer { return signal.LayerChallenge }
func (*collector) Defs() []signal.Def  { return Defs() }
func (*collector) Phases() []signal.Phase {
	return []signal.Phase{signal.PhaseSensor, signal.PhaseChallenge}
}

// Collect implements signal.Collector.
func (c *collector) Collect(ctx context.Context, rc *signal.RequestContext) ([]signal.Signal, error) {
	if c.lk == nil || rc == nil {
		return nil, nil
	}
	kid := rc.Attrs[signal.AttrKid]
	if kid == "" || rc.Attrs[signal.AttrKeyStatus] != signal.KeyOK {
		return nil, nil
	}
	h, err := c.lk.Lookup(ctx, kid)
	if err != nil {
		return nil, fmt.Errorf("l7keyhist: %w", err)
	}
	cfg := c.cfg
	var out []signal.Signal
	drift := h.Devices24h >= cfg.DriftDevices || h.UAs24h >= cfg.DriftUAs
	if drift {
		score := 0.8
		if h.Devices24h >= cfg.DriftDevices {
			score = math.Min(1, 0.6+0.2*float64(h.Devices24h-cfg.DriftDevices+1))
		}
		out = append(out, signal.Signal{ID: IDFPDrift, Layer: signal.LayerChallenge, Score: score, Confidence: 0.8,
			Detail: fmt.Sprintf("key seen with %d device hashes, %d UA families in 24h", h.Devices24h, h.UAs24h)})
	}
	switch {
	case h.Bot >= cfg.BadBots && h.Bot > 2*h.Human:
		out = append(out, signal.Signal{ID: IDBadHistory, Layer: signal.LayerChallenge, Score: 0.8, Confidence: 0.9,
			Detail: fmt.Sprintf("key decided bot %d times", h.Bot)})
	case !drift && h.Bot == 0 && h.Human >= cfg.ContinuitySightings && h.Days >= cfg.ContinuityDays:
		out = append(out, signal.Signal{ID: IDContinuity, Layer: signal.LayerChallenge, Score: 1, Confidence: 0.9,
			Detail: fmt.Sprintf("key decided human %d times over %d days", h.Human, h.Days)})
	}
	return out, nil
}
