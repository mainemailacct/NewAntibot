// Package pool implements the cross-site telemetry pool (architecture 17.3):
// the keyed pool identifiers, the PoolReport wire format, the reporting
// exclusions and the Redis aggregate (ab:pool:{kind}:{poolId}).
//
// Privacy: a report never carries a raw IP, ipHash, deviceHash or kid. The
// identifiers are HMAC-SHA256 under AB_POOL_KEY, a key shared by all
// installations of one pool and unrelated to the per-installation hash keys,
// so a pool id cannot be linked back to an ipHash in any decision log.
package pool

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
)

// Transport and storage names.
const (
	Stream     = "AB_POOL"
	Subject    = "ab.pool.v1"
	KeyPrefix  = "ab:pool:"
	OrgCfgKey  = "ab:orgcfg:pool:" // + orgId: STRING off|consume|contribute (absent = consume)
	TTL        = 7 * 24 * time.Hour
	MaxMembers = 256 // bound per pool key; the lowest scores are evicted
	scoreUnit  = 1e13
)

// Kinds of pool identifiers.
const (
	KindIP     = "ip"
	KindDevice = "device"
	KindKid    = "kid"
)

// Modes of the org setting.
const (
	ModeOff        = "off"
	ModeConsume    = "consume"
	ModeContribute = "contribute"
)

// Severities.
const (
	SevDeceive = 1
	SevBot     = 2
	SevTrap    = 3
)

// ValidMode reports whether m is a known mode.
func ValidMode(m string) bool { return m == ModeOff || m == ModeConsume || m == ModeContribute }

// Report is the NATS message body.
type Report struct {
	V    int    `json:"v"`
	Kind string `json:"kind"`
	H    string `json:"h"`
	O    string `json:"o"`
	Sev  int    `json:"sev"`
	TS   int64  `json:"ts"` // unix milliseconds
}

func mac(key []byte, msg string, n int) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msg))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))[:n]
}

// PoolID returns the 22 character pool identifier of id (ipHash, deviceHash or kid).
func PoolID(key []byte, kind, id string) string { return mac(key, kind+"|"+id, 22) }

// OrgTag returns the 11 character pseudonymous tag of an org.
func OrgTag(key []byte, orgID string) string { return mac(key, "org|"+orgID, 11) }

// AggKey returns ab:pool:{kind}:{poolId}.
func AggKey(kind, poolID string) string { return KeyPrefix + kind + ":" + poolID }

// Observation is what the edge knows after a final verdict.
type Observation struct {
	OrgID       string
	Action      string // BLOCK | DECEIVE count; anything else is not reported
	TrapVeto    bool   // a trap veto decided the request (sev 3)
	Verified    bool   // verified agent
	Whitelisted bool
	IPShared    bool // mobile, CGNAT or private address: kind ip is never reported
	IPHash      string
	DeviceHash  string
	Kid         string
}

// Build returns the reports for o (nil when nothing may be shared).
func Build(key []byte, o Observation, now time.Time) []Report {
	if len(key) == 0 || o.OrgID == "" || o.Verified || o.Whitelisted {
		return nil
	}
	sev := 0
	switch o.Action {
	case "BLOCK":
		sev = SevBot
	case "DECEIVE":
		sev = SevDeceive
	default:
		return nil
	}
	if o.TrapVeto {
		sev = SevTrap
	}
	tag := OrgTag(key, o.OrgID)
	ts := now.UnixMilli()
	var out []Report
	add := func(kind, id string) {
		if id != "" {
			out = append(out, Report{V: 1, Kind: kind, H: PoolID(key, kind, id), O: tag, Sev: sev, TS: ts})
		}
	}
	if !o.IPShared {
		add(KindIP, o.IPHash)
	}
	add(KindDevice, o.DeviceHash)
	add(KindKid, o.Kid)
	return out
}

func b64ok(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// Valid reports whether r is a well-formed report.
func (r Report) Valid() bool {
	return r.V == 1 && (r.Kind == KindIP || r.Kind == KindDevice || r.Kind == KindKid) &&
		b64ok(r.H, 22) && b64ok(r.O, 11) && r.Sev >= 1 && r.Sev <= 3 && r.TS > 0
}

// Apply merges r into the aggregate. It is idempotent per (pool id, orgTag): the
// member is the org tag and its score only ever grows. Reports of an org beyond
// maxPerOrgMin per minute are dropped (returns false), so one org cannot flood
// the pool. A malformed report is an error.
func Apply(ctx context.Context, rdb redis.UniversalClient, r Report, now time.Time, maxPerOrgMin int) (bool, error) {
	if !r.Valid() {
		return false, errors.New("pool: invalid report")
	}
	if maxPerOrgMin > 0 {
		rl := fmt.Sprintf("%srl:%s:%d", KeyPrefix, r.O, now.Unix()/60)
		p := rdb.Pipeline()
		inc := p.Incr(ctx, rl)
		p.Expire(ctx, rl, 2*time.Minute)
		if _, err := p.Exec(ctx); err != nil {
			return false, err
		}
		if inc.Val() > int64(maxPerOrgMin) {
			return false, nil
		}
	}
	key := AggKey(r.Kind, r.H)
	p := rdb.Pipeline()
	p.ZAddGT(ctx, key, redis.Z{Score: float64(r.Sev)*scoreUnit + float64(r.TS), Member: r.O})
	p.ZRemRangeByRank(ctx, key, 0, -(MaxMembers + 1))
	p.Expire(ctx, key, TTL)
	_, err := p.Exec(ctx)
	return err == nil, err
}

// Result of Count.
type Result struct {
	Orgs   int  // distinct org tags other than own, within the window
	Strong bool // at least one of them came from a device or kid key
}

// Count returns the distinct org tags (excluding ownTag) flagged on the given keys within 7 days.
func Count(ctx context.Context, rdb redis.UniversalClient, keys []string, strong []bool, ownTag string, now time.Time) (Result, error) {
	if len(keys) == 0 {
		return Result{}, nil
	}
	p := rdb.Pipeline()
	cmds := make([]*redis.ZSliceCmd, len(keys))
	for i, k := range keys {
		cmds[i] = p.ZRangeWithScores(ctx, k, 0, -1)
	}
	if _, err := p.Exec(ctx); err != nil && !errors.Is(err, redis.Nil) {
		return Result{}, err
	}
	cutoff := now.Add(-TTL).UnixMilli()
	seen := map[string]struct{}{}
	var res Result
	for i, c := range cmds {
		for _, z := range c.Val() {
			tag, _ := z.Member.(string)
			if tag == "" || tag == ownTag {
				continue
			}
			ts := int64(z.Score) % int64(scoreUnit)
			if ts < cutoff {
				continue
			}
			seen[tag] = struct{}{}
			if strong[i] {
				res.Strong = true
			}
		}
	}
	res.Orgs = len(seen)
	return res, nil
}

// Itoa is a tiny helper for evidence values.
func Itoa(n int) string { return strconv.Itoa(n) }
