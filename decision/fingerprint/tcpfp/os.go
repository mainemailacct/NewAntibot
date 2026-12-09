package tcpfp

import (
	"strconv"
	"strings"
)

// OS family names returned by GuessOS.
const (
	FamilyWindows = "windows"
	FamilyLinux   = "linux"  // includes Android and ChromeOS
	FamilyDarwin  = "darwin" // macOS and iOS/iPadOS
	FamilyFreeBSD = "freebsd"
	FamilyScanner = "scanner" // masscan / zmap / nmap-like raw-socket tools
	FamilyUnknown = "unknown"
)

// OSGuess is the result of GuessOS.
type OSGuess struct {
	Family     string  // one of the Family* constants
	Confidence float64 // [0,1]
	InitialTTL int     // 32, 64, 128 or 255 (observed TTL rounded up)
	Hops       int     // InitialTTL - observed TTL
	// TTLConsistent is false when the family implied by the option layout
	// expects a different initial TTL than the one observed (a hint that the
	// packet was relayed or rewritten). Always true for unknown families.
	TTLConsistent bool
	// Reason is a short, PII-free explanation of the match.
	Reason string
}

// InitialTTL rounds an observed TTL up to the nearest common initial value
// (32, 64, 128, 255) and returns it together with the implied hop count.
//
// Reasoning: operating systems ship with a small set of default initial TTLs
// (Linux/macOS/BSD 64, Windows 128, some network gear and raw scanners 255,
// ancient stacks 32); paths longer than ~30 hops are rare, so rounding up is
// right in the overwhelming majority of cases.
func InitialTTL(ttl uint8) (initial, hops int) {
	t := int(ttl)
	switch {
	case t <= 32:
		initial = 32
	case t <= 64:
		initial = 64
	case t <= 128:
		initial = 128
	default:
		initial = 255
	}
	return initial, initial - t
}

// Option layouts, as produced by the parser (see SYN.Layout). Each is the
// order in which the vendor's TCP stack emits SYN options; the order is the
// single most reliable passive discriminator because it is fixed in code.
const (
	// Windows Vista..11: MSS, NOP, WS, NOP, NOP, SACK-permitted; no timestamps.
	layoutWindows = "mss,nop,ws,nop,nop,sok"
	// Windows XP / Windows with window scaling disabled.
	layoutWindowsNoWS = "mss,nop,nop,sok"
	// Linux (all 2.6+ and 3.x-6.x incl. Android, ChromeOS): MSS, SACK-perm, TS, NOP, WS.
	layoutLinux = "mss,sok,ts,nop,ws"
	// macOS / iOS: MSS, NOP, WS, NOP, NOP, TS, SACK-perm, EOL.
	layoutDarwin = "mss,nop,ws,nop,nop,ts,sok,eol"
	// Darwin variant observed without the trailing EOL.
	layoutDarwinNoEOL = "mss,nop,ws,nop,nop,ts,sok"
	// FreeBSD: MSS, NOP, WS, SACK-perm, TS.
	layoutFreeBSD = "mss,nop,ws,sok,ts"
)

// Window sizes that stacks of each family are known to advertise in a SYN.
// A match only adds confidence; a miss never changes the family.
var (
	windowsWindows = map[uint16]bool{8192: true, 16384: true, 64240: true, 65535: true}
	darwinWindows  = map[uint16]bool{65535: true}
	freebsdWindows = map[uint16]bool{65535: true, 32768: true, 16384: true}
)

// GuessOS infers the sender's OS family from a parsed SYN.
//
// Algorithm: (1) detect raw-socket scanner stacks; (2) classify by the
// option layout, which identifies the vendor stack; (3) adjust confidence by
// the window size and by whether the observed TTL rounds to the family's
// expected initial TTL. A layout match with a TTL mismatch lowers confidence
// instead of switching family, since a TTL is easily changed by middleboxes
// while the option order is not.
func GuessOS(s *SYN) OSGuess {
	if s == nil {
		return OSGuess{Family: FamilyUnknown, TTLConsistent: true}
	}
	ittl, hops := InitialTTL(s.TTL)
	g := OSGuess{Family: FamilyUnknown, InitialTTL: ittl, Hops: hops, TTLConsistent: true}

	if conf, why := scannerScore(s, ittl); conf > 0 {
		g.Family, g.Confidence, g.Reason = FamilyScanner, conf, why
		return g
	}

	var fam string
	var base float64
	var wantTTL int
	var winOK bool
	switch s.Layout {
	case layoutWindows:
		fam, base, wantTTL, winOK = FamilyWindows, 0.85, 128, windowsWindows[s.Window]
	case layoutWindowsNoWS:
		fam, base, wantTTL, winOK = FamilyWindows, 0.7, 128, windowsWindows[s.Window]
	case layoutLinux:
		fam, base, wantTTL, winOK = FamilyLinux, 0.85, 64, s.Window != 0
	case layoutDarwin:
		fam, base, wantTTL, winOK = FamilyDarwin, 0.9, 64, darwinWindows[s.Window]
	case layoutDarwinNoEOL:
		fam, base, wantTTL, winOK = FamilyDarwin, 0.75, 64, darwinWindows[s.Window]
	case layoutFreeBSD:
		fam, base, wantTTL, winOK = FamilyFreeBSD, 0.75, 64, freebsdWindows[s.Window]
	default:
		g.Reason = "unrecognized option layout"
		return g
	}
	g.Family, g.Reason = fam, "option layout "+s.Layout
	conf := base
	if winOK {
		conf += 0.05
	} else {
		conf -= 0.1
	}
	if ittl == wantTTL {
		conf += 0.05
	} else {
		g.TTLConsistent = false
		conf -= 0.25
	}
	// Timestamps carrying a zero TSval or non-zero echo are not what vendor
	// stacks emit: the packet was likely crafted.
	if s.HasQuirk(QuirkTS0) || s.HasQuirk(QuirkTSEcr) {
		conf -= 0.2
	}
	g.Confidence = clamp01(conf)
	return g
}

// scannerScore recognises stacks that do not come from a full OS TCP
// implementation. Returns confidence 0 when not scanner-like.
//
// Reasoning (documented per tool, from their public source/behavior):
//   - zmap: no options, window 65535, IP ID fixed to 54321, TTL 255.
//   - masscan: window 1024, only an MSS option (1460), TTL 255 by default,
//     random IP ID and sequence.
//   - nmap -sS: windows of 1024/2048/3072/4096 with a lone MSS option; its
//     OS-detection probes use unusual option orders (e.g. WS before MSS).
//   - generic raw-socket tools (hping3, scapy defaults): no options at all.
func scannerScore(s *SYN, ittl int) (float64, string) {
	if s.IPID == 54321 && s.OptLen == 0 {
		return 0.95, "zmap-like (id 54321, no options)"
	}
	if s.Layout == TokMSS {
		switch s.Window {
		case 1024, 2048, 3072, 4096:
			if ittl == 255 {
				return 0.9, "masscan-like (mss only, tiny window, ttl 255)"
			}
			return 0.8, "nmap-like (mss only, tiny window)"
		}
		if ittl == 255 {
			return 0.6, "raw mss-only syn, ttl 255"
		}
		return 0, ""
	}
	if s.OptLen == 0 {
		if ittl == 255 {
			return 0.85, "optionless syn, ttl 255"
		}
		return 0.7, "optionless syn"
	}
	// Option orders no OS emits: MSS present but not first (nmap OS-detect
	// probes use e.g. "ws,nop,mss,..."), and a lone SACK/TS with no MSS.
	if s.HasMSS && !strings.HasPrefix(s.Layout, TokMSS) {
		return 0.65, "mss not first option"
	}
	return 0, ""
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

// quirkOrder is the canonical quirk order used in signatures.
var quirkOrder = []string{
	QuirkDF, QuirkIDNZ, QuirkIDZ, QuirkECN, QuirkTOS, QuirkFlow, QuirkSeq0,
	QuirkAck, QuirkURG, QuirkFlags, QuirkRSV, QuirkTS0, QuirkTSEcr, QuirkPad,
	QuirkOptDup, QuirkOptLen, QuirkOptJunk, QuirkNoMSS, QuirkMSSOdd, QuirkWSBig,
}

// Signature renders s in our compact, p0f-inspired (but independent) format:
//
//	ver:ittl+hops:olen:mss:win,wscale:layout:quirks
//
// where
//   - ver     IP version, 4 or 6
//   - ittl    observed TTL rounded up to 32/64/128/255; hops = ittl - TTL
//   - olen    length in bytes of the TCP options
//   - mss     MSS option value, or * when absent
//   - win     window size; written "mss*N" when it is an exact multiple N of
//     the MSS (stacks commonly derive their window that way), else decimal
//   - wscale  window-scale shift, or * when absent
//   - layout  comma-separated option order: mss ws sok ts nop eol, ?K for an
//     unknown kind K, ! when truncated
//   - quirks  comma-separated: df, id+ (DF with non-zero ID), id- (no DF, zero
//     ID), ecn, tos, flow, seq0, ack, urg, flags, rsv, ts0, tsecr, pad, dup,
//     optlen, junk, nomss, mssodd, wsbig
//
// Example: "4:64+3:20:1460:mss*44,7:mss,sok,ts,nop,ws:df,id+"
func Signature(s *SYN) string {
	if s == nil {
		return ""
	}
	ittl, hops := InitialTTL(s.TTL)
	var b strings.Builder
	b.Grow(64)
	b.WriteString(strconv.Itoa(s.Version))
	b.WriteByte(':')
	b.WriteString(strconv.Itoa(ittl))
	b.WriteByte('+')
	b.WriteString(strconv.Itoa(hops))
	b.WriteByte(':')
	b.WriteString(strconv.Itoa(s.OptLen))
	b.WriteByte(':')
	if s.HasMSS {
		b.WriteString(strconv.Itoa(int(s.MSS)))
	} else {
		b.WriteByte('*')
	}
	b.WriteByte(':')
	if s.HasMSS && s.MSS > 0 && s.Window%s.MSS == 0 && s.Window != 0 {
		b.WriteString("mss*")
		b.WriteString(strconv.Itoa(int(s.Window / s.MSS)))
	} else {
		b.WriteString(strconv.Itoa(int(s.Window)))
	}
	b.WriteByte(',')
	if s.WScale >= 0 {
		b.WriteString(strconv.Itoa(s.WScale))
	} else {
		b.WriteByte('*')
	}
	b.WriteByte(':')
	b.WriteString(s.Layout)
	b.WriteByte(':')
	first := true
	for _, q := range quirkOrder {
		if s.HasQuirk(q) {
			if !first {
				b.WriteByte(',')
			}
			b.WriteString(q)
			first = false
		}
	}
	return b.String()
}
