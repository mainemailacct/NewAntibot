// Package l1tcp turns passive TCP/IP SYN fingerprints into L1 signals:
// OS-vs-User-Agent mismatches, scanner-like stacks, tunnel/VPN MSS values and
// TTL anomalies. It only acts on SYNs the edge marked Trusted.
package l1tcp

import (
	"context"
	"strconv"

	"antibot/decision/fingerprint/tcpfp"
	"antibot/decision/signal"
)

// Signal IDs.
const (
	IDOSMismatch    = "l1.tcp.os_mismatch"
	IDUncommonStack = "l1.tcp.uncommon_stack"
	IDTunnelMSS     = "l1.tcp.tunnel_mss"
	IDTTLAnomaly    = "l1.tcp.ttl_anomaly"
)

// uaOSConfidence is how much we trust the UA-derived OS: the UA is trivially
// forged (that is the point of the mismatch signal) but when it is wrong in a
// way that disagrees with the stack, a mismatch is still the signal.
const uaOSConfidence = 0.9

type collector struct{}

// New returns the L1 TCP/IP fingerprint collector.
func New() signal.Collector { return collector{} }

func (collector) Name() string { return "l1tcp" }

// Inline marks the collector as CPU-only: the engine runs it without a timeout (T-027b).
func (collector) Inline() bool        { return true }
func (collector) Layer() signal.Layer { return signal.LayerNetwork }

// Defs returns the signal Defs of the L1 TCP collector (used by the catalogue generator).
func Defs() []signal.Def { return collector{}.Defs() }

func (collector) Defs() []signal.Def {
	return []signal.Def{
		{ID: IDOSMismatch, Layer: signal.LayerNetwork, DefaultWeight: 2.0, Category: signal.CatUnknownBot,
			Description: "TCP SYN fingerprint implies an OS family incompatible with the User-Agent OS"},
		{ID: IDUncommonStack, Layer: signal.LayerNetwork, DefaultWeight: 2.5, Category: signal.CatAutomationTool,
			Description: "Scanner-like TCP stack, tiny window or missing options typical of raw-socket tools"},
		{ID: IDTunnelMSS, Layer: signal.LayerNetwork, DefaultWeight: 0.8, Category: signal.CatProxy,
			Description: "TCP MSS suggests tunnel/VPN encapsulation"},
		{ID: IDTTLAnomaly, Layer: signal.LayerNetwork, DefaultWeight: 0.6, Category: signal.CatProxy,
			Description: "Implausible hop count or TTL inconsistent with the inferred OS"},
	}
}

// Collect evaluates the trusted SYN in rc.TCP. It returns no signals when the
// SYN is absent, untrusted or unparseable.
func (collector) Collect(ctx context.Context, rc *signal.RequestContext) ([]signal.Signal, error) {
	if rc == nil || rc.TCP == nil || !rc.TCP.Trusted || len(rc.TCP.RawSYN) == 0 {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s, err := tcpfp.ParseSYN(rc.TCP.RawSYN)
	if err != nil {
		return nil, nil // malformed capture: neutral, never an error on the request path
	}
	g := tcpfp.GuessOS(s)
	sig := tcpfp.Signature(s)

	var out []signal.Signal
	if v, ok := osMismatch(rc.Enrich.Device.OS, g, sig); ok {
		out = append(out, v)
	}
	if v, ok := uncommonStack(s, g, sig); ok {
		out = append(out, v)
	}
	if v, ok := tunnelMSS(s, sig); ok {
		out = append(out, v)
	}
	if v, ok := ttlAnomaly(s, g, sig); ok {
		out = append(out, v)
	}
	return out, nil
}

// uaFamily maps a UA-derived OS (signal.DeviceInfo.OS) to the stack family
// it must run: Android and ChromeOS are Linux kernels, iOS and macOS Darwin.
func uaFamily(os string) string {
	switch os {
	case "windows":
		return tcpfp.FamilyWindows
	case "linux", "android", "chromeos":
		return tcpfp.FamilyLinux
	case "macos", "ios":
		return tcpfp.FamilyDarwin
	}
	return "" // "other"/unknown: no opinion
}

func osMismatch(uaOS string, g tcpfp.OSGuess, sig string) (signal.Signal, bool) {
	want := uaFamily(uaOS)
	if want == "" || g.Confidence < 0.5 {
		return signal.Signal{}, false
	}
	switch g.Family {
	case tcpfp.FamilyWindows, tcpfp.FamilyLinux, tcpfp.FamilyDarwin, tcpfp.FamilyFreeBSD:
	default:
		return signal.Signal{}, false // unknown / scanner: not an OS opinion
	}
	if g.Family == want {
		return signal.Signal{}, false
	}
	// FreeBSD-derived stacks and Linux are hard to tell apart for UAs that
	// claim Linux; do not accuse.
	if g.Family == tcpfp.FamilyFreeBSD && want == tcpfp.FamilyLinux {
		return signal.Signal{}, false
	}
	return signal.Signal{
		ID: IDOSMismatch, Layer: signal.LayerNetwork,
		Score: 1, Confidence: uaOSConfidence * g.Confidence,
		Category: signal.CatUnknownBot,
		Detail:   "UA OS " + uaOS + " but TCP stack looks like " + g.Family,
		Evidence: map[string]string{"ua_os": uaOS, "tcp_os": g.Family, "tcp_sig": sig},
	}, true
}

func uncommonStack(s *tcpfp.SYN, g tcpfp.OSGuess, sig string) (signal.Signal, bool) {
	score, conf, why := 0.0, 0.0, ""
	set := func(sc, cf float64, w string) {
		if sc > score {
			score, conf, why = sc, cf, w
		}
	}
	if g.Family == tcpfp.FamilyScanner {
		set(1, g.Confidence, g.Reason)
	}
	if g.Family != tcpfp.FamilyScanner {
		switch {
		case s.Window == 0:
			set(0.8, 0.7, "zero window")
		case s.Window < 1024:
			set(0.6, 0.6, "tiny window")
		}
		if !s.HasMSS {
			set(0.6, 0.6, "no MSS option")
		} else if s.MSS < 536 {
			set(0.6, 0.6, "tiny MSS")
		}
		if s.Layout == tcpfp.TokMSS && g.InitialTTL != 255 {
			set(0.5, 0.5, "MSS-only options")
		}
		if s.HasQuirk(tcpfp.QuirkRSV) {
			set(0.7, 0.7, "reserved TCP bits set")
		}
		if s.HasQuirk(tcpfp.QuirkTS0) {
			set(0.5, 0.6, "zero timestamp")
		}
		if s.HasQuirk(tcpfp.QuirkPad) {
			set(0.4, 0.5, "non-zero option padding")
		}
		if s.HasQuirk(tcpfp.QuirkOptJunk) && g.Family == tcpfp.FamilyUnknown {
			set(0.3, 0.4, "unknown TCP options")
		}
	}
	if score == 0 {
		return signal.Signal{}, false
	}
	return signal.Signal{
		ID: IDUncommonStack, Layer: signal.LayerNetwork,
		Score: score, Confidence: conf,
		Category: signal.CatAutomationTool,
		Detail:   why,
		Evidence: map[string]string{"tcp_os": g.Family, "tcp_sig": sig},
	}, true
}

// Tunnel MSS reasoning
//
// A client's SYN carries MSS = path MTU - 40 (IPv4) or - 60 (IPv6), clamped
// by the NIC, PPPoE, mobile gateways and VPN software. Encapsulation shrinks
// the MTU, so a small MSS suggests a tunnel. The value is NOT a reliable
// proxy marker on its own, so the rule is conservative:
//
//	MSS >= 1400            never fires. Includes Ethernet 1460 (v4) / 1440
//	                       (v6), PPPoE 1452 (v4) / 1432 (v6), 1448, 1420, 1412,
//	                       1410 and 1400 (common clamps).
//	1360..1399             never fires: very common mobile-carrier clamps
//	                       (1360, 1380, 1390, ...) and also WireGuard's default
//	                       MTU 1420 (MSS 1380). This is a deliberate false
//	                       negative to avoid hitting mobile users.
//	mobileMSS (below 1360) never fires: carrier values seen on 464XLAT / IPv6-
//	                       only mobile networks and some DSL/cable gateways.
//	1200..1359 otherwise   fires at 0.8: IPsec/IKEv2 (~1360-1250), L2TP/IPsec
//	                       (~1260-1300), OpenVPN with mssfix (~1200-1330),
//	                       WARP / IPv6-minimum-MTU tunnels (1220-1240).
//	1000..1199             fires at 0.9: heavily nested tunnels.
//	536..999               not tunnel-like; handled as a tiny-MSS raw stack.
const (
	mssNeutralMin   = 1360
	mssTunnelMin    = 1200
	mssNestedTunnel = 1000
)

// mobileMSS values below mssNeutralMin that real carrier/consumer networks
// produce and which must not be treated as tunnel evidence.
var mobileMSS = map[uint16]bool{
	1336: true, 1340: true, 1344: true, 1348: true, 1350: true, 1356: true, 1358: true,
}

func tunnelMSS(s *tcpfp.SYN, sig string) (signal.Signal, bool) {
	if !s.HasMSS || s.MSS >= mssNeutralMin || s.MSS < mssNestedTunnel || mobileMSS[s.MSS] {
		return signal.Signal{}, false
	}
	score := 0.8
	if s.MSS < mssTunnelMin {
		score = 0.9
	}
	return signal.Signal{
		ID: IDTunnelMSS, Layer: signal.LayerNetwork,
		Score: score, Confidence: 0.6,
		Category: signal.CatProxy,
		Detail:   "MSS " + strconv.Itoa(int(s.MSS)) + " suggests encapsulation",
		Evidence: map[string]string{"mss": strconv.Itoa(int(s.MSS)), "tcp_sig": sig},
	}, true
}

// maxPlausibleHops: Internet paths rarely exceed ~30 hops; beyond 40 the TTL
// has been tampered with or the initial TTL is non-standard.
const maxPlausibleHops = 40

func ttlAnomaly(s *tcpfp.SYN, g tcpfp.OSGuess, sig string) (signal.Signal, bool) {
	if g.Family == tcpfp.FamilyScanner {
		return signal.Signal{}, false // scanners pick arbitrary TTLs; covered elsewhere
	}
	score, why := 0.0, ""
	switch {
	case s.TTL == 0:
		score, why = 0.7, "TTL 0"
	case !g.TTLConsistent:
		score, why = 0.7, "TTL inconsistent with "+g.Family+" stack"
	case g.Hops > maxPlausibleHops:
		score, why = 0.6, "implausible hop count "+strconv.Itoa(g.Hops)
	}
	if score == 0 {
		return signal.Signal{}, false
	}
	return signal.Signal{
		ID: IDTTLAnomaly, Layer: signal.LayerNetwork,
		Score: score, Confidence: 0.6,
		Category: signal.CatProxy,
		Detail:   why,
		Evidence: map[string]string{"ttl": strconv.Itoa(int(s.TTL)), "hops": strconv.Itoa(g.Hops), "tcp_sig": sig},
	}, true
}
