// Package l8nav implements the navigation-pattern collector (architecture 16.4,
// request phase, I/O): link enumeration (many distinct links and/or 404 probes
// in a short window), machine-regular request timing, and one device opening
// many links within seconds.
//
// State is in Redis (ab:nav:d:{deviceId}, ab:nav:i:{ipHash} ZSETs of
// "slugHash:rid" scored by timestamp in ms, ab:nav:404:{ipHash} counter); the
// edge fills it through Recorder after each request. The collector only reads.
//
// False-positive design: device-keyed evidence can reach full strength, but
// IP-keyed evidence (many people can share an IP: offices, schools, carriers) is
// capped so that it stays below 1.5 points, halved for mobile networks and
// ignored for private/CGNAT addresses. See README.md.
package l8nav

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"

	"antibot/decision/signal"
	"antibot/internal/contract"
)

// Signal IDs.
const (
	IDEnumeration   = "l8.nav.enumeration"
	IDUniformTiming = "l8.nav.uniform_timing"
	IDLinkBurst     = "l8.nav.link_burst"
	// IDFunnelSkip is the beacon-phase signal (architecture 16.9).
	IDFunnelSkip = "l8.nav.funnel_skip"
)

// Redis key prefixes (architecture 16.4).
const (
	KeyDevice = "ab:nav:d:"
	KeyIP     = "ab:nav:i:"
	Key404    = "ab:nav:404:"
)

// Thresholds. Collector constants, mirrored in the catalogue descriptions.
const (
	EnumWindow      = 60 * time.Second
	EnumDeviceSlugs = 8  // distinct links per device in EnumWindow
	EnumIPSlugs     = 25 // distinct links per IP in EnumWindow
	Enum404         = 5  // 404 probes per IP in 10 min
	// Funnel skip (beacon phase): the landing page lived less than FunnelBounceMs, or was never visible and
	// lived less than FunnelHiddenMs. A human bounce is plausible, so the score stays low (<= 0.8 x 0.7 x 1.0 = 0.56 points).
	FunnelBounceMs   = 300
	FunnelHiddenMs   = 1500
	BurstWindow      = 10 * time.Second
	BurstDevice      = 6  // distinct links per device in BurstWindow
	BurstIP          = 20 // distinct links per IP in BurstWindow
	UniformMin       = 6  // requests
	UniformMaxCV     = 0.1
	UniformMinMeanMs = 20.0
	// IPScoreCap bounds the Score of IP-keyed evidence: 2.5 x 0.5 x 0.8 = 1.0 point at most.
	IPScoreCap = 0.5
)

var defs = []signal.Def{
	{ID: IDEnumeration, Layer: signal.LayerApplication, DefaultWeight: 2.5, Category: signal.CatAutomationTool,
		Description: "Link enumeration: >= 8 distinct links from one device in 60 s (IP-keyed: >= 25, or >= 5 not-found probes in 10 min; IP-keyed evidence is capped and halved for mobile networks)"},
	{ID: IDUniformTiming, Layer: signal.LayerApplication, DefaultWeight: 1.5, Category: signal.CatAutomationTool,
		Description: "Machine-regular timing: >= 6 requests with inter-arrival coefficient of variation < 0.1 (IP-keyed evidence capped and halved for mobile)"},
	{ID: IDLinkBurst, Layer: signal.LayerApplication, DefaultWeight: 1.5, Category: signal.CatAutomationTool,
		Description: "One device opened >= 6 distinct links within 10 s (IP-keyed: >= 20; capped and halved for mobile)"},
	{ID: IDFunnelSkip, Layer: signal.LayerApplication, DefaultWeight: 1.0, Category: signal.CatUnknownBot,
		Description: "Landing-page funnel skip (beacon): the page lived < 300 ms, or was never visible and lived < 1.5 s (low score: humans bounce too)"},
}

// Defs returns the signal Defs (used by the catalogue generator).
func Defs() []signal.Def { return append([]signal.Def(nil), defs...) }

// SlugHash is the opaque link identifier used in the ZSET members: the first 12
// hex chars of SHA-256("ab-nav-1|" + orgID + "|" + linkKey). linkKey is the link
// id when the link resolved, else the requested path.
func SlugHash(orgID, linkKey string) string {
	h := sha256.Sum256([]byte("ab-nav-1|" + orgID + "|" + linkKey))
	return hex.EncodeToString(h[:6])
}

// Recorder writes navigation state; the edge calls it after each request.
type Recorder struct{ rdb redis.UniversalClient }

// NewRecorder returns a Recorder. rdb must not be nil.
func NewRecorder(rdb redis.UniversalClient) *Recorder { return &Recorder{rdb: rdb} }

// Record adds one request to the device and IP ZSETs (empty ids are skipped),
// trims them to NavMaxEntries and refreshes the TTL.
func (r *Recorder) Record(ctx context.Context, orgID, linkKey, rid, deviceID, ipHash string, ts time.Time) error {
	member := SlugHash(orgID, linkKey) + ":" + rid
	score := float64(ts.UnixMilli())
	pipe := r.rdb.Pipeline()
	for _, k := range []string{prefixed(KeyDevice, deviceID), prefixed(KeyIP, ipHash)} {
		if k == "" {
			continue
		}
		pipe.ZAdd(ctx, k, redis.Z{Score: score, Member: member})
		pipe.ZRemRangeByRank(ctx, k, 0, -int64(contract.NavMaxEntries)-1)
		pipe.Expire(ctx, k, contract.NavTTL)
	}
	_, err := pipe.Exec(ctx)
	return err
}

// Record404 counts one not-found response for ipHash.
func (r *Recorder) Record404(ctx context.Context, ipHash string) error {
	if ipHash == "" {
		return nil
	}
	pipe := r.rdb.Pipeline()
	pipe.Incr(ctx, Key404+ipHash)
	pipe.Expire(ctx, Key404+ipHash, contract.NavTTL)
	_, err := pipe.Exec(ctx)
	return err
}

func prefixed(p, id string) string {
	if id == "" {
		return ""
	}
	return p + id
}

type entry struct {
	slug string
	rid  string
	ts   int64 // ms
}

// Reader is the part of redis the collector needs (a *redis.Client satisfies it).
type Reader = redis.UniversalClient

type collector struct {
	rdb redis.UniversalClient
	now func() time.Time
}

// New returns the navigation collector. With a nil rdb it emits nothing. now
// may be nil (rc.ReceivedAt is used, falling back to the wall clock).
func New(rdb redis.UniversalClient, now func() time.Time) signal.Collector {
	return &collector{rdb: rdb, now: now}
}

func (*collector) Name() string        { return "l8nav" }
func (*collector) Layer() signal.Layer { return signal.LayerApplication }
func (*collector) Defs() []signal.Def  { return Defs() }
func (*collector) Phases() []signal.Phase {
	return []signal.Phase{signal.PhaseRequest, signal.PhaseBeacon}
}

func (c *collector) clock(rc *signal.RequestContext) time.Time {
	switch {
	case c.now != nil:
		return c.now()
	case !rc.ReceivedAt.IsZero():
		return rc.ReceivedAt
	}
	return time.Now()
}

func parse(zs []redis.Z) []entry {
	out := make([]entry, 0, len(zs))
	for _, z := range zs {
		m, _ := z.Member.(string)
		slug, rid, _ := strings.Cut(m, ":")
		out = append(out, entry{slug: slug, rid: rid, ts: int64(z.Score)})
	}
	return out
}

// Collect implements signal.Collector. A Redis error is returned as a collector
// error (the engine degrades), never turned into a signal.
func (c *collector) Collect(ctx context.Context, rc *signal.RequestContext) ([]signal.Signal, error) {
	if rc == nil {
		return nil, nil
	}
	if rc.Phase == signal.PhaseBeacon {
		return funnelSkip(rc.Beacon), nil
	}
	if c.rdb == nil {
		return nil, nil
	}
	deviceID := rc.Attrs[signal.AttrDeviceID]
	ipID := rc.IPHash
	ipUsable := ipID != "" && !rc.Enrich.IsPrivate
	if deviceID == "" && !ipUsable {
		return nil, nil
	}
	now := c.clock(rc)
	nowMs := now.UnixMilli()
	rng := &redis.ZRangeBy{Min: strconv.FormatInt(nowMs-int64(contract.NavTTL/time.Millisecond), 10), Max: "+inf"}
	pipe := c.rdb.Pipeline()
	var dev, ip *redis.ZSliceCmd
	var n404 *redis.StringCmd
	if deviceID != "" {
		dev = pipe.ZRangeByScoreWithScores(ctx, KeyDevice+deviceID, rng)
	}
	if ipUsable {
		ip = pipe.ZRangeByScoreWithScores(ctx, KeyIP+ipID, rng)
		n404 = pipe.Get(ctx, Key404+ipID)
	}
	if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, redis.Nil) {
		return nil, fmt.Errorf("l8nav: %w", err)
	}
	cur := entry{slug: SlugHash(rc.OrgID, firstNonEmpty(rc.LinkID, rc.Path)), rid: rc.RequestID, ts: nowMs}
	ipFactor := IPScoreCap
	if rc.Enrich.ASNClass == "mobile" {
		ipFactor /= 2 // carriers put thousands of people behind one address
	}

	best := map[string]signal.Signal{}
	emit := func(id string, score, conf float64, detail string) {
		if score <= 0 {
			return
		}
		if o, ok := best[id]; ok && o.Score*o.Confidence >= score*conf {
			return
		}
		best[id] = signal.Signal{ID: id, Layer: signal.LayerApplication, Score: math.Min(1, score), Confidence: conf, Detail: detail}
	}
	if dev != nil {
		c.evaluate(parse(dev.Val()), cur, 1, EnumDeviceSlugs, BurstDevice, "device", emit)
	}
	if ip != nil {
		c.evaluate(parse(ip.Val()), cur, ipFactor, EnumIPSlugs, BurstIP, "IP", emit)
		if n404 != nil {
			if n, err := n404.Int(); err == nil && n >= Enum404 {
				emit(IDEnumeration, math.Min(ipFactor, 0.4+0.02*float64(n-Enum404)), 0.8,
					fmt.Sprintf("%d not-found probes from this IP in 10 min", n))
			}
		}
	}
	if len(best) == 0 {
		return nil, nil
	}
	out := make([]signal.Signal, 0, len(best))
	for _, s := range best {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// funnelSkip scores the beacon's landing-page navigation summary (no Redis involved).
func funnelSkip(b *signal.BeaconData) []signal.Signal {
	if b == nil || b.Nav == nil || b.Nav.DwellMs <= 0 {
		return nil // dwell 0 / absent = not measured, never evidence
	}
	n := b.Nav
	hidden := n.Visible != nil && !*n.Visible
	var score float64
	var detail string
	switch {
	case n.DwellMs < FunnelBounceMs:
		score, detail = 0.5, fmt.Sprintf("landing page lived %.0f ms", n.DwellMs)
		if hidden {
			score, detail = 0.8, fmt.Sprintf("landing page lived %.0f ms and was never visible", n.DwellMs)
		}
	case hidden && n.DwellMs < FunnelHiddenMs:
		score, detail = 0.8, fmt.Sprintf("landing page never visible, lived %.0f ms", n.DwellMs)
	default:
		return nil
	}
	return []signal.Signal{{ID: IDFunnelSkip, Layer: signal.LayerApplication, Score: score, Confidence: 0.7, Detail: detail}}
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// evaluate applies the three rules to one key's history plus the current request.
// factor caps the Score (1 = uncapped, device-keyed).
func (c *collector) evaluate(hist []entry, cur entry, factor float64, enumSlugs, burstSlugs int, who string, emit func(string, float64, float64, string)) {
	seen := map[string]bool{}
	all := make([]entry, 0, len(hist)+1)
	for _, e := range hist {
		if e.rid != "" && e.rid == cur.rid {
			continue // already recorded (a later phase of this request)
		}
		if e.rid != "" {
			if seen[e.rid] {
				continue
			}
			seen[e.rid] = true
		}
		all = append(all, e)
	}
	all = append(all, cur)
	sort.Slice(all, func(i, j int) bool { return all[i].ts < all[j].ts })

	distinct := func(window time.Duration) int {
		set := map[string]struct{}{}
		for _, e := range all {
			if cur.ts-e.ts <= window.Milliseconds() {
				set[e.slug] = struct{}{}
			}
		}
		return len(set)
	}
	if n := distinct(EnumWindow); n >= enumSlugs {
		emit(IDEnumeration, math.Min(factor, 0.5+0.1*float64(n-enumSlugs)), 0.8, fmt.Sprintf("%d distinct links from this %s in 60 s", n, who))
	}
	if n := distinct(BurstWindow); n >= burstSlugs {
		emit(IDLinkBurst, math.Min(factor, 0.6+0.1*float64(n-burstSlugs)), 0.8, fmt.Sprintf("%d distinct links from this %s in 10 s", n, who))
	}
	if len(all) >= UniformMin {
		tail := all
		if len(tail) > 12 {
			tail = tail[len(tail)-12:]
		}
		var sum, sumSq float64
		k := float64(len(tail) - 1)
		for i := 1; i < len(tail); i++ {
			d := float64(tail[i].ts - tail[i-1].ts)
			sum += d
			sumSq += d * d
		}
		mean := sum / k
		if mean >= UniformMinMeanMs {
			variance := sumSq/k - mean*mean
			cv := math.Sqrt(math.Max(0, variance)) / mean
			if cv < UniformMaxCV {
				emit(IDUniformTiming, math.Min(factor, 0.5+0.5*(1-cv/UniformMaxCV)), 0.7,
					fmt.Sprintf("%d requests from this %s with timing CV %.2f", len(tail), who, cv))
			}
		}
	}
}
