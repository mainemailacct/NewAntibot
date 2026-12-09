// Package l8pool implements the cross-site pool collector (architecture 17.3,
// request + sensor phase, I/O): l8.pool.flagged fires when at least
// AB_POOL_MIN_ORGS other organisations flagged the same IP, device or device key
// within 7 days. It is a weak reputation signal: never a veto, never for
// whitelisted or verified agents, never for ip on mobile/CGNAT/private addresses,
// and the requesting org's own reports never count.
package l8pool

import (
	"context"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"

	"antibot/decision/pool"
	"antibot/decision/signal"
)

// IDFlagged is the signal ID.
const IDFlagged = "l8.pool.flagged"

// DefaultMinOrgs is AB_POOL_MIN_ORGS.
const DefaultMinOrgs = 3

var defs = []signal.Def{{
	ID: IDFlagged, Layer: signal.LayerApplication, DefaultWeight: 1.5, Category: signal.CatKnownBad,
	Description: "At least AB_POOL_MIN_ORGS other organisations flagged this IP, device or device key as a bot within 7 days (cross-site pool)",
}}

// Defs returns the signal Defs.
func Defs() []signal.Def { return append([]signal.Def(nil), defs...) }

// Config configures the collector.
type Config struct {
	Key     []byte // AB_POOL_KEY (empty disables the collector)
	MinOrgs int    // default 3
	// Mode returns the org's pooling mode (off|consume|contribute); nil = consume.
	Mode func(ctx context.Context, orgID string) string
}

type collector struct {
	rdb redis.UniversalClient
	cfg Config
}

// New returns the pool collector.
func New(rdb redis.UniversalClient, cfg Config) signal.Collector {
	if cfg.MinOrgs <= 0 {
		cfg.MinOrgs = DefaultMinOrgs
	}
	return &collector{rdb: rdb, cfg: cfg}
}

func (*collector) Name() string        { return "l8pool" }
func (*collector) Layer() signal.Layer { return signal.LayerApplication }
func (*collector) Defs() []signal.Def  { return Defs() }
func (*collector) Phases() []signal.Phase {
	return []signal.Phase{signal.PhaseRequest, signal.PhaseSensor}
}

// Score is min(1, (n-2)/3).
func Score(n int) float64 {
	s := float64(n-2) / 3
	if s > 1 {
		return 1
	}
	if s < 0 {
		return 0
	}
	return s
}

// Collect implements signal.Collector.
func (c *collector) Collect(ctx context.Context, rc *signal.RequestContext) ([]signal.Signal, error) {
	if rc == nil || rc.OrgID == "" || len(c.cfg.Key) == 0 || c.rdb == nil {
		return nil, nil
	}
	mode := pool.ModeConsume
	if c.cfg.Mode != nil {
		mode = c.cfg.Mode(ctx, rc.OrgID)
	}
	if mode == pool.ModeOff {
		return nil, nil
	}
	for _, p := range rc.Prior {
		if p.ID == "l7.botauth.verified" {
			return nil, nil
		}
	}
	var keys []string
	var strong []bool
	add := func(kind, id string, s bool) {
		if id != "" {
			keys = append(keys, pool.AggKey(kind, pool.PoolID(c.cfg.Key, kind, id)))
			strong = append(strong, s)
		}
	}
	if !rc.Enrich.IsPrivate && rc.Enrich.ASNClass != "mobile" {
		add(pool.KindIP, rc.IPHash, false)
	}
	add(pool.KindDevice, rc.Attrs[signal.AttrDeviceHash], true)
	if rc.Attrs[signal.AttrKeyStatus] != signal.KeyInvalid {
		add(pool.KindKid, rc.Attrs[signal.AttrKid], true)
	}
	if len(keys) == 0 {
		return nil, nil
	}
	now := rc.ReceivedAt
	if now.IsZero() {
		now = time.Now()
	}
	res, err := pool.Count(ctx, c.rdb, keys, strong, pool.OrgTag(c.cfg.Key, rc.OrgID), now)
	if err != nil {
		return nil, fmt.Errorf("l8pool: %w", err)
	}
	if res.Orgs < c.cfg.MinOrgs {
		return nil, nil
	}
	conf := 0.6
	if res.Strong {
		conf = 0.8
	}
	return []signal.Signal{{
		ID: IDFlagged, Layer: signal.LayerApplication, Score: Score(res.Orgs), Confidence: conf,
		Category: signal.CatKnownBad, Detail: "flagged by other organisations in the cross-site pool",
		Evidence: map[string]string{"pool_orgs": pool.Itoa(res.Orgs)},
	}}, nil
}
