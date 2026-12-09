package server

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"time"

	"antibot/decision/engine"
	"antibot/decision/signal"
	"antibot/internal/contract"
)

// IP flagging (`ab:ip:flagged:{ipHash}`, written for bot decisions with Risk >= 90).
//
// A flag costs every later visitor of that address points (`l1.ip.flagged`), so it must not punish
// shared addresses (T-027b requirement 6):
//   - mobile ASNs and private / CGNAT addresses are never flagged;
//   - datacenter / hosting addresses (and Tor / datacenter categories) are flagged at once for 7 d, as before;
//   - everything else (residential, business, education, unknown) is flagged only after at least two distinct
//     bot device ids or two distinct UA families were decided within 24 h, for 24 h and with reduced confidence.
const (
	flagTTLDatacenter = 7 * 24 * time.Hour
	flagTTLShared     = 24 * time.Hour
	flagConfShared    = 0.5 // l1ip scales the signal confidence with this value (default 0.9 when absent)
	flagCandidateKey  = "ab:ip:flagcand:"
)

// flaggedValue is the JSON stored at ab:ip:flagged:{ipHash}: contract.FlaggedIP plus optional fields (additive).
type flaggedValue struct {
	contract.FlaggedIP
	Conf  float64 `json:"conf,omitempty"`  // confidence of l1.ip.flagged; absent = default
	Class string  `json:"class,omitempty"` // "shared" when flagged on corroboration only
	// Devs lists the bot device ids behind a shared flag (T-055): l1ip applies the flag only to those devices, so a
	// bot behind a CGNAT / residential address does not flag the next human device for 24 h.
	Devs []string `json:"devs,omitempty"`
}

const maxFlagDevs = 20

type flagKind int

const (
	flagNever  flagKind = iota // mobile, private / CGNAT
	flagDirect                 // datacenter / hosting
	flagShared                 // needs corroboration
)

func flagKindOf(e *signal.Enrichment, cat signal.Category) flagKind {
	switch {
	case e.IsPrivate || e.ASNClass == "mobile":
		return flagNever
	case e.ASNClass == "datacenter" || e.ASNClass == "hosting" ||
		cat == signal.CatDatacenter || cat == signal.CatTor:
		return flagDirect
	default:
		return flagShared
	}
}

// uaFamily is a coarse client family (browser|os|type) used to tell bots apart behind one address.
func uaFamily(e *signal.Enrichment) string {
	return e.Device.Browser + "|" + e.Device.OS + "|" + e.Device.Type
}

// flag marks the client IP as flagged (async) according to the rules above. deviceHash is the sensor-phase
// device hash ("" in the request phase). rc is only read before the async hop (it is immutable anyway).
func (h *Handler) flag(rc *signal.RequestContext, d *engine.Decision, deviceHash string) {
	iph := rc.IPHash
	if iph == "" {
		return
	}
	kind := flagKindOf(&rc.Enrich, d.Category)
	if kind == flagNever {
		h.metrics.flagSkipped.Inc()
		return
	}
	reason := string(d.Category)
	if reason == "" {
		reason = "high_risk"
	}
	val := flaggedValue{FlaggedIP: contract.FlaggedIP{Reason: reason, Risk: d.Risk, TS: h.now().UTC()}}
	ttl := flagTTLDatacenter
	var members []string
	if kind == flagShared {
		val.Conf, val.Class, ttl = flagConfShared, "shared", flagTTLShared
		id := deviceHash
		if id == "" {
			id = rc.Attrs["device_id"]
		}
		if id != "" {
			members = append(members, "d:"+id)
		}
		members = append(members, "u:"+uaFamily(&rc.Enrich))
	}
	payload, _ := json.Marshal(val)
	h.async(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if kind == flagShared {
			key := flagCandidateKey + iph
			pipe := h.rdb.Pipeline()
			pipe.SAdd(ctx, key, members)
			pipe.Expire(ctx, key, flagTTLShared)
			mem := pipe.SMembers(ctx, key)
			if _, err := pipe.Exec(ctx); err != nil {
				h.log.Warn("flag candidate failed", "err", err.Error())
				return
			}
			var devs, uas int
			all := mem.Val()
			var devIDs []string
			for _, m := range all {
				switch {
				case strings.HasPrefix(m, "d:"):
					devs++
					if len(devIDs) < maxFlagDevs {
						devIDs = append(devIDs, m[2:])
					}
				case strings.HasPrefix(m, "u:"):
					uas++
				}
			}
			if devs < 2 && uas < 2 {
				h.metrics.flagSkipped.Inc() // one bot so far: not enough to condemn a shared address
				return
			}
			sort.Strings(devIDs)
			val.Devs = devIDs
			payload, _ = json.Marshal(val)
		}
		if err := h.rdb.Set(ctx, contract.FlaggedKey(iph), payload, ttl).Err(); err != nil {
			h.log.Warn("flag ip failed", "err", err.Error())
			return
		}
		h.metrics.flagWritten.WithLabelValues(map[bool]string{true: "shared", false: "direct"}[kind == flagShared]).Inc()
	})
}
