// Package l1ip is the Layer-1 IP/ASN signal collector: Tor, known-bad,
// open-proxy, locally flagged IPs, datacenter / mobile / residential ASN
// classes, and verification of crawler / link-preview agent claims.
package l1ip

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/redis/go-redis/v9"

	"antibot/decision/ipintel"
	"antibot/decision/signal"
	"antibot/internal/contract"
)

// Signal IDs.
const (
	IDTorExit            = "l1.ip.tor_exit"
	IDKnownBad           = "l1.ip.known_bad"
	IDOpenProxy          = "l1.ip.open_proxy"
	IDFlagged            = "l1.ip.flagged"
	IDDatacenter         = "l1.asn.datacenter"
	IDResidential        = "l1.asn.residential"
	IDMobile             = "l1.asn.mobile"
	IDAgentVerified      = "l1.agent.verified"
	IDAgentClaimedUnverf = "l1.agent.claimed_unverified"
)

var defs = []signal.Def{
	{ID: IDTorExit, Layer: signal.LayerNetwork, DefaultWeight: 3.0, Category: signal.CatTor, Description: "Client IP is a published Tor exit node"},
	{ID: IDKnownBad, Layer: signal.LayerNetwork, DefaultWeight: 3.5, Category: signal.CatKnownBad, Description: "Client IP is on a known-bad network list (FireHOL level1 / Spamhaus DROP)"},
	{ID: IDOpenProxy, Layer: signal.LayerNetwork, DefaultWeight: 2.5, Category: signal.CatProxy, Description: "Client IP is listed as an open proxy"},
	{ID: IDFlagged, Layer: signal.LayerNetwork, DefaultWeight: 2.0, Category: signal.CatKnownBad, Description: "Client IP was previously flagged as a bot by this platform (Redis, 7 d)"},
	{ID: IDDatacenter, Layer: signal.LayerNetwork, DefaultWeight: 3.2, Category: signal.CatDatacenter, Description: "Client IP belongs to a datacenter / hosting / cloud network"},
	{ID: IDResidential, Layer: signal.LayerNetwork, DefaultWeight: -0.6, Description: "Client IP belongs to a residential ISP (trust)"},
	{ID: IDMobile, Layer: signal.LayerNetwork, DefaultWeight: -0.9, Description: "Client IP belongs to a mobile carrier (trust)"},
	{ID: IDAgentVerified, Layer: signal.LayerNetwork, DefaultWeight: 0, Category: signal.CatVerifiedAgent, Veto: signal.VetoAllow, Description: "User-Agent claims a known crawler/link-preview agent and the IP is verified as theirs (VetoAllow)"},
	{ID: IDAgentClaimedUnverf, Layer: signal.LayerNetwork, DefaultWeight: 4.0, Category: signal.CatAutomationTool, Veto: signal.VetoBot, Description: "User-Agent claims a known crawler/link-preview agent but the IP is provably not theirs (VetoBot)"},
}

// Collector implements signal.Collector.
type Collector struct {
	intel *ipintel.Intel
	rdb   redis.UniversalClient
}

// New returns the L1 IP collector. rdb may be nil, which disables
// l1.ip.flagged. intel must be non-nil.
func New(intel *ipintel.Intel, rdb redis.UniversalClient) signal.Collector {
	return &Collector{intel: intel, rdb: rdb}
}

// Name implements signal.Collector.
func (c *Collector) Name() string { return "l1ip" }

// Layer implements signal.Collector.
func (c *Collector) Layer() signal.Layer { return signal.LayerNetwork }

// Defs returns the signal Defs of the L1 IP collector (used by the catalogue generator).
func Defs() []signal.Def { return append([]signal.Def(nil), defs...) }

// Defs implements signal.Collector. The returned slice is a copy.
func (c *Collector) Defs() []signal.Def { return append([]signal.Def(nil), defs...) }

// Confidence levels: list-based facts are strong, heuristics weaker.
const (
	confTor      = 0.95
	confBad      = 0.9
	confProxy    = 0.7
	confFlagged  = 0.9
	confDCList   = 0.9
	confDCName   = 0.5
	confTrustASN = 0.8
	confTrustNam = 0.4
)

// Collect implements signal.Collector.
func (c *Collector) Collect(ctx context.Context, rc *signal.RequestContext) ([]signal.Signal, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ip := rc.ClientIP
	if !ip.IsValid() || ipintel.IsPrivate(ip) {
		return nil, nil
	}
	info := c.intel.Lookup(ip)
	if info.Private {
		return nil, nil
	}

	var out []signal.Signal

	// Agent claims first: a verified agent short-circuits everything else.
	if agent := ipintel.DetectAgent(rc.UserAgent); agent != "" {
		verdict, method := c.intel.VerifyAgent(agent, ip)
		switch verdict {
		case ipintel.AgentVerified:
			return []signal.Signal{{
				ID: IDAgentVerified, Layer: signal.LayerNetwork, Score: 1, Confidence: 1,
				Veto: signal.VetoAllow, Category: signal.CatVerifiedAgent,
				Detail:   "verified " + agent + " via " + string(method),
				Evidence: map[string]string{"agent": agent, "method": string(method)},
			}}, nil
		case ipintel.AgentUnverified:
			out = append(out, signal.Signal{
				ID: IDAgentClaimedUnverf, Layer: signal.LayerNetwork, Score: 1, Confidence: 1,
				Veto: signal.VetoBot, Category: signal.CatAutomationTool,
				Detail:   "User-Agent claims " + agent + " but IP is not in its published ranges",
				Evidence: map[string]string{"agent": agent},
			})
		}
	}

	if info.Tor {
		out = append(out, sig(IDTorExit, confTor, "IP is a Tor exit node", signal.CatTor))
	}
	if info.KnownBad {
		out = append(out, sig(IDKnownBad, confBad, "IP is on a known-bad network list", signal.CatKnownBad))
	}
	if info.OpenProxy {
		out = append(out, sig(IDOpenProxy, confProxy, "IP is listed as an open proxy", signal.CatProxy))
	}
	if c.rdb != nil && rc.IPHash != "" {
		val, err := c.rdb.Get(ctx, contract.FlaggedKey(rc.IPHash)).Result()
		switch {
		case err == nil && flagAppliesToDevice(val, rc.Attrs[signal.AttrDeviceID]):
			out = append(out, sig(IDFlagged, flaggedConf(val), "IP was previously flagged as a bot", signal.CatKnownBad))
		case err == nil, errors.Is(err, redis.Nil):
		case ctx.Err() != nil:
			return out, ctx.Err()
		}
		// Other Redis errors: this single signal is skipped, the rest stand.
	}

	switch string(info.Class) {
	case "datacenter":
		s := sig(IDDatacenter, confDCList, "IP belongs to a datacenter network (AS"+itoa(info.ASN)+")", signal.CatDatacenter)
		s.Evidence = map[string]string{"source": info.ClassSource, "asn": itoa(info.ASN)}
		out = append(out, s)
	case "hosting":
		s := sig(IDDatacenter, confDCName, "AS organisation name suggests hosting", signal.CatDatacenter)
		s.Evidence = map[string]string{"source": "name", "asn": itoa(info.ASN)}
		out = append(out, s)
	case "mobile", "residential":
		// Trust only when nothing negative is known about the IP.
		if info.Tor || info.KnownBad || info.OpenProxy {
			break
		}
		conf, id := confTrustASN, IDMobile
		if info.Class == "residential" {
			id = IDResidential
		}
		if info.ClassByName() {
			conf = confTrustNam
		}
		s := sig(id, conf, "IP belongs to a "+string(info.Class)+" network", signal.CatNone)
		s.Evidence = map[string]string{"source": info.ClassSource, "asn": itoa(info.ASN)}
		out = append(out, s)
	}
	return out, nil
}

// flaggedConf is the confidence of l1.ip.flagged for a stored flag: the optional "conf" field written for
// shared (residential / business) addresses lowers it (T-027b); absent or invalid = confFlagged.
func flaggedConf(val string) float64 {
	var v struct {
		Conf float64 `json:"conf"`
	}
	if json.Unmarshal([]byte(val), &v) == nil && v.Conf > 0 && v.Conf < confFlagged {
		return v.Conf
	}
	return confFlagged
}

// flagAppliesToDevice implements the per-device decay of shared-address flags (T-055): a flag with class "shared"
// that lists the bot device ids it was raised for only applies to those devices; every other device behind the
// address (the next human on a CGNAT / residential line) is not penalised. Datacenter flags and legacy shared flags
// without a device list apply to everyone.
func flagAppliesToDevice(val, deviceID string) bool {
	var v struct {
		Class string   `json:"class"`
		Devs  []string `json:"devs"`
	}
	if json.Unmarshal([]byte(val), &v) != nil || v.Class != "shared" || len(v.Devs) == 0 {
		return true
	}
	for _, d := range v.Devs {
		if d == deviceID && d != "" {
			return true
		}
	}
	return false
}

func sig(id string, conf float64, detail string, cat signal.Category) signal.Signal {
	return signal.Signal{ID: id, Layer: signal.LayerNetwork, Score: 1, Confidence: conf, Category: cat, Detail: detail}
}

func itoa(n uint32) string {
	var b [10]byte
	i := len(b)
	if n == 0 {
		return "0"
	}
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
