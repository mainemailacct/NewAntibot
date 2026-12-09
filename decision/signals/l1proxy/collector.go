// Package l1proxy detects rotating residential proxies, click farms and burst
// traffic from short-window per-IP / per-device statistics kept in Redis.
package l1proxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"

	"antibot/decision/signal"
)

// Signal IDs.
const (
	IDIPChurn      = "l1.proxy.ip_churn"
	IDFPDiversity  = "l1.proxy.fp_diversity"
	IDVelocity     = "l1.proxy.velocity"
	IDSessionBurst = "l1.proxy.session_burst"
)

const keyPrefix = "ab:px:"

type collector struct {
	rdb redis.UniversalClient
	cfg Config
}

// New returns the L1 proxy/velocity collector. Each Collect performs exactly
// one Redis pipeline round trip.
func New(rdb redis.UniversalClient, cfg Config) signal.Collector {
	return &collector{rdb: rdb, cfg: cfg.withDefaults()}
}

func (c *collector) Name() string        { return "l1proxy" }
func (c *collector) Layer() signal.Layer { return signal.LayerNetwork }

// Defs returns the signal Defs of the L1 proxy collector (used by the catalogue generator).
func Defs() []signal.Def { return (&collector{}).Defs() }

func (c *collector) Defs() []signal.Def {
	return []signal.Def{
		{ID: IDIPChurn, Layer: signal.LayerNetwork, DefaultWeight: 2.2, Category: signal.CatResidentialProxy,
			Description: "One device ID seen from many IPs/ASNs or several countries within minutes (rotating residential proxy / impossible travel)"},
		{ID: IDFPDiversity, Layer: signal.LayerNetwork, DefaultWeight: 1.2, Category: signal.CatProxy,
			Description: "Unusually many distinct client profiles (UA, language, client hints, JA4) behind one IP; dampened for mobile/NAT networks"},
		{ID: IDVelocity, Layer: signal.LayerNetwork, DefaultWeight: 2.5, Category: signal.CatClickFarm,
			Description: "Request rate per IP (per link or globally) per minute far above human levels; dampened for mobile/NAT networks"},
		{ID: IDSessionBurst, Layer: signal.LayerNetwork, DefaultWeight: 1.5, Category: signal.CatClickFarm,
			Description: "Many freshly minted device IDs from one IP in a short window (cookie-less farm)"},
	}
}

func shortHash(parts ...string) string {
	h := sha256.New()
	for i, p := range parts {
		if i > 0 {
			h.Write([]byte{0})
		}
		h.Write([]byte(p))
	}
	var sum [sha256.Size]byte
	return hex.EncodeToString(h.Sum(sum[:0])[:10])
}

func header(rc *signal.RequestContext, name string) string {
	for i := range rc.Headers {
		if strings.EqualFold(rc.Headers[i].Name, name) {
			return rc.Headers[i].Value
		}
	}
	return ""
}

func bucket(now time.Time, w time.Duration) int64 { return now.Unix() / int64(w/time.Second) }

func bkey(prefix, id string, b int64) string {
	return keyPrefix + prefix + ":" + id + ":" + strconv.FormatInt(b, 10)
}

// ramp maps count to [0,1]: 0 below min, 0.5 at min, 1 at full.
func ramp(n, min, full int) float64 {
	if n < min {
		return 0
	}
	if full <= min {
		return 1
	}
	if n >= full {
		return 1
	}
	return 0.5 + 0.5*float64(n-min)/float64(full-min)
}

func (c *collector) damp(class signal.ASNClass) float64 {
	switch class {
	case "mobile":
		return c.cfg.MobileDamp
	case "business":
		return c.cfg.BusinessDamp
	case "education", "government":
		return c.cfg.EduGovDamp
	}
	return 1
}

// Collect implements signal.Collector.
func (c *collector) Collect(ctx context.Context, rc *signal.RequestContext) ([]signal.Signal, error) {
	if rc.Enrich.IsPrivate || rc.IPHash == "" {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cfg := &c.cfg
	now := cfg.Now()
	ip := rc.IPHash
	devID := rc.Attrs["device_id"]
	isNew := rc.Attrs["device_id_new"] == "1"

	pipe := c.rdb.Pipeline()

	// --- ip_churn: HLLs per device over current+previous bucket.
	var churnIP, churnASN, churnCC *redis.IntCmd
	if devID != "" && !isNew {
		dh := shortHash(devID)
		b := bucket(now, cfg.ChurnWindow)
		ttl := 2 * cfg.ChurnWindow
		kIP, kASN, kCC := bkey("dip", dh, b), bkey("dasn", dh, b), bkey("dcc", dh, b)
		pipe.PFAdd(ctx, kIP, ip)
		pipe.Expire(ctx, kIP, ttl)
		hasASN, hasCC := rc.Enrich.ASN != 0, rc.Enrich.Country != ""
		if hasASN {
			pipe.PFAdd(ctx, kASN, strconv.FormatUint(uint64(rc.Enrich.ASN), 10))
			pipe.Expire(ctx, kASN, ttl)
		}
		if hasCC {
			pipe.PFAdd(ctx, kCC, rc.Enrich.Country)
			pipe.Expire(ctx, kCC, ttl)
		}
		churnIP = pipe.PFCount(ctx, kIP, bkey("dip", dh, b-1))
		churnASN = pipe.PFCount(ctx, kASN, bkey("dasn", dh, b-1))
		churnCC = pipe.PFCount(ctx, kCC, bkey("dcc", dh, b-1))
	}

	// --- fp_diversity
	prof := shortHash(rc.UserAgent, header(rc, "accept-language"), header(rc, "sec-ch-ua"), rc.Attrs["ja4"])
	fb := bucket(now, cfg.FPWindow)
	kFP := bkey("fp", ip, fb)
	pipe.PFAdd(ctx, kFP, prof)
	pipe.Expire(ctx, kFP, 2*cfg.FPWindow)
	fpCnt := pipe.PFCount(ctx, kFP, bkey("fp", ip, fb-1))

	// --- velocity (sliding: current bucket + weighted previous bucket)
	vw := cfg.VelocityWindow
	vb := bucket(now, vw)
	frac := float64(now.UnixNano()%int64(vw)) / float64(vw)
	var linkCur, globCur *redis.IntCmd
	var linkPrev, globPrev *redis.StringCmd
	if rc.LinkID != "" {
		lid := shortHash(rc.LinkID)
		k := bkey("vl", ip+":"+lid, vb)
		linkCur = pipe.Incr(ctx, k)
		pipe.Expire(ctx, k, 2*vw)
		linkPrev = pipe.Get(ctx, bkey("vl", ip+":"+lid, vb-1))
	}
	kg := bkey("vg", ip, vb)
	globCur = pipe.Incr(ctx, kg)
	pipe.Expire(ctx, kg, 2*vw)
	globPrev = pipe.Get(ctx, bkey("vg", ip, vb-1))

	// --- session_burst
	var burst *redis.IntCmd
	if isNew {
		k := bkey("nd", ip, bucket(now, cfg.BurstWindow))
		burst = pipe.Incr(ctx, k)
		pipe.Expire(ctx, k, 2*cfg.BurstWindow)
	}

	_, err := pipe.Exec(ctx)
	if err != nil && !errors.Is(err, redis.Nil) {
		return nil, err
	}
	// Exec reports the first failing command; redis.Nil on the "previous
	// bucket" GETs is expected. Any other per-command error is fatal.
	cmds := []redis.Cmder{fpCnt, globCur, globPrev}
	for _, cmd := range []redis.Cmder{churnIP, churnASN, churnCC, linkCur, linkPrev, burst} {
		if !isNil(cmd) {
			cmds = append(cmds, cmd)
		}
	}
	for _, cmd := range cmds {
		if e := cmd.Err(); e != nil && !errors.Is(e, redis.Nil) {
			return nil, e
		}
	}

	var out []signal.Signal
	damp := c.damp(rc.Enrich.ASNClass)

	if churnIP != nil {
		if s, ok := c.churnSignal(int(churnIP.Val()), int(churnASN.Val()), int(churnCC.Val()), rc.Enrich.ASNClass); ok {
			out = append(out, s)
		}
	}
	if n := int(fpCnt.Val()); n >= cfg.FPProfiles {
		score := ramp(n, cfg.FPProfiles, cfg.FPFull)
		out = append(out, signal.Signal{
			ID: IDFPDiversity, Layer: signal.LayerNetwork, Score: score,
			Confidence: clamp01(cfg.FPMaxConfid * damp * (0.5 + 0.5*score)),
			Detail:     "many distinct client profiles behind one IP",
			Evidence:   map[string]string{"profiles": strconv.Itoa(n), "window": cfg.FPWindow.String(), "asn_class": string(rc.Enrich.ASNClass)},
		})
	}
	if s, ok := c.velocitySignal(linkCur, linkPrev, globCur, globPrev, frac, damp, string(rc.Enrich.ASNClass)); ok {
		out = append(out, s)
	}
	if burst != nil {
		if n := int(burst.Val()); n >= cfg.BurstNew {
			score := ramp(n, cfg.BurstNew, cfg.BurstFull)
			out = append(out, signal.Signal{
				ID: IDSessionBurst, Layer: signal.LayerNetwork, Score: score,
				Confidence: clamp01(0.85 * damp),
				Detail:     "many freshly minted device IDs from one IP",
				Evidence:   map[string]string{"new_ids": strconv.Itoa(n), "window": cfg.BurstWindow.String(), "asn_class": string(rc.Enrich.ASNClass)},
			})
		}
	}
	return out, nil
}

// isNil reports whether cmd is an untyped or typed-nil command pointer.
func isNil(c redis.Cmder) bool {
	switch v := c.(type) {
	case *redis.IntCmd:
		return v == nil
	case *redis.StringCmd:
		return v == nil
	}
	return c == nil
}

func (c *collector) churnSignal(ips, asns, ccs int, class signal.ASNClass) (signal.Signal, bool) {
	cfg := &c.cfg
	sIP := ramp(ips, cfg.ChurnIPs, cfg.ChurnIPsFull)
	sASN := ramp(asns, cfg.ChurnASNs, cfg.ChurnASNsFull)
	sCC := ramp(ccs, cfg.ChurnCountries, cfg.ChurnCountriesF)
	// Impossible travel is the strongest single indicator, but 2 countries can
	// be a VPN toggle, so cap its base score below the multi-country case.
	if sCC > 0 && ccs == cfg.ChurnCountries {
		sCC = 0.7
	}
	score := max(sIP, sASN, sCC)
	if score == 0 {
		return signal.Signal{}, false
	}
	conf := 0.9
	if sASN == 0 && sCC == 0 { // IP count alone: carriers rotate addresses
		conf = 0.8
		if class == "mobile" {
			conf = 0.5
		}
	}
	// Corroboration across dimensions raises strength.
	dims := 0
	for _, s := range []float64{sIP, sASN, sCC} {
		if s > 0 {
			dims++
		}
	}
	if dims > 1 {
		score = clamp01(score + 0.1*float64(dims-1))
	}
	return signal.Signal{
		ID: IDIPChurn, Layer: signal.LayerNetwork, Score: score, Confidence: conf,
		Detail: "device ID seen from many networks in a short window",
		Evidence: map[string]string{
			"ips": strconv.Itoa(ips), "asns": strconv.Itoa(asns), "countries": strconv.Itoa(ccs),
			"window": cfg.ChurnWindow.String(),
		},
	}, true
}

func (c *collector) velocitySignal(linkCur *redis.IntCmd, linkPrev *redis.StringCmd, globCur *redis.IntCmd, globPrev *redis.StringCmd, frac, damp float64, class string) (signal.Signal, bool) {
	cfg := &c.cfg
	// Sliding estimate: current bucket + remaining share of the previous one.
	est := func(cur *redis.IntCmd, prev *redis.StringCmd) int {
		if cur == nil {
			return 0
		}
		v := float64(cur.Val())
		if prev != nil {
			if p, err := prev.Int64(); err == nil {
				v += float64(p) * (1 - frac)
			}
		}
		return int(v)
	}
	l := est(linkCur, linkPrev)
	g := est(globCur, globPrev)
	sL := ramp(l, cfg.LinkRate, cfg.LinkRateFull)
	sG := ramp(g, cfg.GlobalRate, cfg.GlobalRateFull)
	score := max(sL, sG)
	if score == 0 {
		return signal.Signal{}, false
	}
	return signal.Signal{
		ID: IDVelocity, Layer: signal.LayerNetwork, Score: score,
		Confidence: clamp01(0.9 * damp),
		Detail:     "request rate per IP above human levels",
		Evidence: map[string]string{
			"link_rate": strconv.Itoa(l), "global_rate": strconv.Itoa(g),
			"window": cfg.VelocityWindow.String(), "asn_class": class,
		},
	}, true
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}
