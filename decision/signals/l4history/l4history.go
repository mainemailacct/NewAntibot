// Package l4history implements the sensor-phase device-history collector
// (architecture 15.5, 15.9) on top of devhist: one device from many IPs, one IP
// shared by many devices, devices with a bad track record, and trusted
// returning devices. It emits nothing without a device hash.
package l4history

import (
	"context"
	"fmt"
	"math"

	"antibot/decision/devhist"
	"antibot/decision/signal"
)

// Signal IDs.
const (
	IDManyIPs     = "l4.device.many_ips"
	IDIPCrowded   = "l4.device.ip_crowded"
	IDBadHistory  = "l4.device.bad_history"
	IDGoodHistory = "l4.device.good_history"
)

var defs = []signal.Def{
	{ID: IDManyIPs, Layer: signal.LayerDevice, DefaultWeight: 2.0, Category: signal.CatResidentialProxy,
		Description: "The same device hash was seen from many distinct IPs within 24 h (rotating proxy pool)"},
	{ID: IDIPCrowded, Layer: signal.LayerDevice, DefaultWeight: 1.5, Category: signal.CatClickFarm,
		Description: "Many distinct device hashes came from this IP within 1 h (device farm behind one address); relaxed for carrier CGNAT"},
	{ID: IDBadHistory, Layer: signal.LayerDevice, DefaultWeight: 2.5, Category: signal.CatKnownBad,
		Description: "This device was repeatedly decided bot, or flagged after a very high-risk bot decision"},
	{ID: IDGoodHistory, Layer: signal.LayerDevice, DefaultWeight: -1.5,
		Description: "Trusted returning device: at least 3 human verdicts across 2+ days and no bot verdicts"},
}

// Defs returns the signal Defs (used by the catalogue generator).
func Defs() []signal.Def { return append([]signal.Def(nil), defs...) }

// Lookuper is the part of devhist.Store the collector needs.
type Lookuper interface {
	Lookup(ctx context.Context, deviceHash, ipHash string) (devhist.History, error)
}

// Config holds the thresholds; zero values take the defaults.
type Config struct {
	ManyIPs          int64 // distinct IPs per device per 24 h that are tolerated (default 5)
	IPCrowded        int64 // distinct devices per IP per 1 h tolerated (default 8)
	MobileFactor     int64 // multiplier on IPCrowded/ManyIPs for mobile ASNs (default 4)
	LowEntropyFactor int64 // multiplier for iOS/Safari, whose device hashes collide across users (default 4)
	BadBots          int64 // bot verdicts that make a device "bad" (default 3)
	GoodHumans       int64 // human verdicts needed for trust (default 3)
	GoodDays         int   // distinct observation days needed for trust (default 2)
	GoodMaxIPs       int64 // trust is withheld when the hash was seen from more distinct IPs in 24 h (default 3)
}

func (c Config) withDefaults() Config {
	d := func(v *int64, def int64) {
		if *v <= 0 {
			*v = def
		}
	}
	d(&c.ManyIPs, 5)
	d(&c.IPCrowded, 8)
	d(&c.MobileFactor, 4)
	d(&c.LowEntropyFactor, 4)
	d(&c.BadBots, 3)
	d(&c.GoodHumans, 3)
	d(&c.GoodMaxIPs, 3)
	if c.GoodDays <= 0 {
		c.GoodDays = 2
	}
	return c
}

type collector struct {
	lk  Lookuper
	cfg Config
}

// New returns the L4 history collector. lk may be a *devhist.Store; with a nil
// lk the collector emits nothing.
func New(lk Lookuper, cfg Config) signal.Collector {
	return &collector{lk: lk, cfg: cfg.withDefaults()}
}

func (*collector) Name() string           { return "l4history" }
func (*collector) Layer() signal.Layer    { return signal.LayerDevice }
func (*collector) Defs() []signal.Def     { return Defs() }
func (*collector) Phases() []signal.Phase { return []signal.Phase{signal.PhaseSensor} }

// Collect implements signal.Collector. A lookup error is returned (the engine
// marks the collector degraded).
func (c *collector) Collect(ctx context.Context, rc *signal.RequestContext) ([]signal.Signal, error) {
	if c.lk == nil || rc == nil {
		return nil, nil
	}
	dh := rc.Attrs[signal.AttrDeviceHash]
	if dh == "" {
		return nil, nil
	}
	h, err := c.lk.Lookup(ctx, dh, rc.IPHash)
	if err != nil {
		return nil, fmt.Errorf("l4history: %w", err)
	}
	cfg := c.cfg
	dev := rc.Enrich.Device
	mobile := rc.Enrich.ASNClass == "mobile"
	// Low-entropy hashes: identical iPhones/Macs (Safari family, any browser on iOS/macOS) collide across people.
	lowEntropy := dev.OS == "ios" || dev.OS == "macos" || dev.Browser == "safari"

	manyLimit, crowdLimit := cfg.ManyIPs, cfg.IPCrowded
	if mobile {
		// Phones roam between Wi-Fi and cellular; carriers put thousands behind one IP.
		manyLimit *= 2
		crowdLimit *= cfg.MobileFactor
	}
	if lowEntropy {
		// Identical iPhones/Macs share a hash: many IPs / devices are expected.
		manyLimit *= cfg.LowEntropyFactor
		crowdLimit *= cfg.LowEntropyFactor
	}

	var out []signal.Signal
	if h.IPs24h > manyLimit {
		out = append(out, signal.Signal{ID: IDManyIPs, Layer: signal.LayerDevice,
			Score: math.Min(1, 0.5+0.1*float64(h.IPs24h-manyLimit)), Confidence: 0.8,
			Detail: fmt.Sprintf("Device seen from %d IPs in 24h", h.IPs24h)})
	}
	if rc.IPHash != "" && !rc.Enrich.IsPrivate && h.Devices1h > crowdLimit {
		out = append(out, signal.Signal{ID: IDIPCrowded, Layer: signal.LayerDevice,
			Score: math.Min(1, 0.5+0.05*float64(h.Devices1h-crowdLimit)), Confidence: 0.7,
			Detail: fmt.Sprintf("%d devices from this IP in 1h", h.Devices1h)})
	}
	bad := h.Flagged || (h.Bot >= cfg.BadBots && h.Bot > 2*h.Human)
	if bad {
		score := 0.8
		if h.Flagged {
			score = 1
		}
		out = append(out, signal.Signal{ID: IDBadHistory, Layer: signal.LayerDevice, Score: score, Confidence: 0.9,
			Detail: fmt.Sprintf("Device decided bot %d times (flagged=%t)", h.Bot, h.Flagged)})
	} else if !lowEntropy && h.IPs24h <= cfg.GoodMaxIPs && h.Human >= cfg.GoodHumans && h.Bot == 0 && h.HumanDays() >= cfg.GoodDays {
		// Fix 12: never inherit trust for a hash that many unrelated people share (low entropy) or that
		// roams across many networks: a bot reproducing a common iPhone/Mac fingerprint must not borrow it.
		out = append(out, signal.Signal{ID: IDGoodHistory, Layer: signal.LayerDevice, Score: 1, Confidence: 0.9,
			Detail: fmt.Sprintf("Device decided human %d times over 2+ days", h.Human)})
	}
	return out, nil
}
