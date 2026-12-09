// Package l8trap implements the deception collector (architecture 16.4, all
// phases, I/O): honeypot hits, followed generated decoys and canary links. All
// three are VetoBot.
//
// The edge only writes the flags (ab:hp:d:{deviceId}, ab:hp:k:{kid},
// ab:hp:i:{ipHash}, ab:decoy:d:{deviceId}); this collector reads them with one
// pipelined EXISTS per request. Whitelisted and verified agents are handled by
// the engine before collectors run (VetoAllow wins over a trap flag and the edge
// never sets flags for them), so this package needs no allow-list of its own.
package l8trap

import (
	"context"
	"errors"
	"fmt"

	"github.com/redis/go-redis/v9"

	"antibot/decision/signal"
)

// Signal IDs.
const (
	IDHoneypot = "l8.honeypot.hit"
	IDCanary   = "l8.canary.hit"
	IDDecoy    = "l8.decoy.followed"
)

// Redis key prefixes written by the edge.
const (
	KeyHoneypotDevice = "ab:hp:d:"
	KeyHoneypotKey    = "ab:hp:k:"
	KeyHoneypotIP     = "ab:hp:i:"
	KeyDecoyDevice    = "ab:decoy:d:"
)

var defs = []signal.Def{
	{ID: IDHoneypot, Layer: signal.LayerApplication, DefaultWeight: 4.0, Category: signal.CatAutomationTool, Veto: signal.VetoBot,
		Description: "This device, device key or (datacenter / repeat) IP followed a hidden honeypot link in the last 24 h"},
	{ID: IDCanary, Layer: signal.LayerApplication, DefaultWeight: 4.0, Category: signal.CatAutomationTool, Veto: signal.VetoBot,
		Description: "A canary link, meant to be hidden on the operator's site, was requested"},
	{ID: IDDecoy, Layer: signal.LayerApplication, DefaultWeight: 4.0, Category: signal.CatAutomationTool, Veto: signal.VetoBot,
		Description: "This device followed a generated decoy page (/__ab/d/...) it could only have been redirected to"},
}

// Defs returns the signal Defs (used by the catalogue generator).
func Defs() []signal.Def { return append([]signal.Def(nil), defs...) }

type collector struct{ rdb redis.UniversalClient }

// New returns the trap collector. With a nil rdb only the canary attr is evaluated.
func New(rdb redis.UniversalClient) signal.Collector { return &collector{rdb: rdb} }

func (*collector) Name() string        { return "l8trap" }
func (*collector) Layer() signal.Layer { return signal.LayerApplication }
func (*collector) Defs() []signal.Def  { return Defs() }
func (*collector) Phases() []signal.Phase {
	return []signal.Phase{signal.PhaseRequest, signal.PhaseSensor, signal.PhaseChallenge, signal.PhaseBeacon}
}

func trap(id, detail string) signal.Signal {
	return signal.Signal{ID: id, Layer: signal.LayerApplication, Score: 1, Confidence: 1, Veto: signal.VetoBot,
		Category: signal.CatAutomationTool, Detail: detail}
}

// Collect implements signal.Collector. A Redis error is returned as a collector
// error (the engine degrades) unless the canary attr already decided the request.
func (c *collector) Collect(ctx context.Context, rc *signal.RequestContext) ([]signal.Signal, error) {
	if rc == nil {
		return nil, nil
	}
	var out []signal.Signal
	// A canary link is requested in the request phase only (the edge sets the attr there).
	if rc.Attrs[signal.AttrCanary] == "1" && (rc.Phase == "" || rc.Phase == signal.PhaseRequest) {
		out = append(out, trap(IDCanary, "canary link requested"))
	}
	if c.rdb == nil {
		return out, nil
	}
	dev := rc.Attrs[signal.AttrDeviceID]
	kid := ""
	if rc.Attrs[signal.AttrKeyStatus] != signal.KeyInvalid {
		kid = rc.Attrs[signal.AttrKid]
	}
	// The IP flag is never written for mobile/CGNAT/private addresses; ignore it for them too.
	ip := rc.IPHash
	if rc.Enrich.IsPrivate || rc.Enrich.ASNClass == "mobile" {
		ip = ""
	}
	if dev == "" && kid == "" && ip == "" {
		return out, nil
	}
	pipe := c.rdb.Pipeline()
	var hpD, hpK, hpI, dc *redis.IntCmd
	if dev != "" {
		hpD = pipe.Exists(ctx, KeyHoneypotDevice+dev)
		dc = pipe.Exists(ctx, KeyDecoyDevice+dev)
	}
	if kid != "" {
		hpK = pipe.Exists(ctx, KeyHoneypotKey+kid)
	}
	if ip != "" {
		hpI = pipe.Exists(ctx, KeyHoneypotIP+ip)
	}
	if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, redis.Nil) {
		if len(out) > 0 {
			return out, nil // already decisive; do not degrade the engine
		}
		return nil, fmt.Errorf("l8trap: %w", err)
	}
	set := func(cmd *redis.IntCmd) bool { return cmd != nil && cmd.Val() > 0 }
	switch {
	case set(hpD):
		out = append(out, trap(IDHoneypot, "device followed a honeypot link"))
	case set(hpK):
		out = append(out, trap(IDHoneypot, "device key followed a honeypot link"))
	case set(hpI):
		out = append(out, trap(IDHoneypot, "IP followed a honeypot link"))
	}
	if set(dc) {
		out = append(out, trap(IDDecoy, "device followed a generated decoy"))
	}
	return out, nil
}
