package tcpfp

import (
	"net/netip"
	"strings"
)

// SYNSpec describes a SYN packet for BuildSYN. It exists so tests (here and
// in dependent packages) can construct fixtures for stacks we cannot capture.
type SYNSpec struct {
	Src, Dst         netip.Addr // must both be v4 or both v6; zero → 192.0.2.1 / 192.0.2.2
	SrcPort, DstPort uint16     // zero → 40000 / 443
	TTL              uint8
	DF               bool
	IPID             uint16
	Seq              uint32
	Window           uint16
	MSS              uint16
	WScale           uint8
	TSVal, TSEcr     uint32
	// Layout is the option order using the Tok* names, e.g.
	// "mss,nop,ws,nop,nop,sok". Empty → no options.
	Layout string
	ECN    bool // set ECE|CWR
}

// BuildSYN assembles IPv4/IPv6 + TCP header bytes (no payload, no checksums
// beyond a zero placeholder) for spec.
func BuildSYN(sp SYNSpec) []byte {
	if !sp.Src.IsValid() {
		sp.Src = netip.MustParseAddr("192.0.2.1")
	}
	if !sp.Dst.IsValid() {
		sp.Dst = netip.MustParseAddr("192.0.2.2")
	}
	if sp.SrcPort == 0 {
		sp.SrcPort = 40000
	}
	if sp.DstPort == 0 {
		sp.DstPort = 443
	}
	var opts []byte
	if sp.Layout != "" {
		for _, tok := range strings.Split(sp.Layout, ",") {
			switch tok {
			case TokMSS:
				opts = append(opts, 2, 4, byte(sp.MSS>>8), byte(sp.MSS))
			case TokWS:
				opts = append(opts, 3, 3, sp.WScale)
			case TokSACK:
				opts = append(opts, 4, 2)
			case TokTS:
				opts = append(opts, 8, 10,
					byte(sp.TSVal>>24), byte(sp.TSVal>>16), byte(sp.TSVal>>8), byte(sp.TSVal),
					byte(sp.TSEcr>>24), byte(sp.TSEcr>>16), byte(sp.TSEcr>>8), byte(sp.TSEcr))
			case TokNOP:
				opts = append(opts, 1)
			case TokEOL:
				opts = append(opts, 0)
			}
		}
		for len(opts)%4 != 0 {
			opts = append(opts, 0)
		}
	}
	tcp := make([]byte, 20+len(opts))
	tcp[0], tcp[1] = byte(sp.SrcPort>>8), byte(sp.SrcPort)
	tcp[2], tcp[3] = byte(sp.DstPort>>8), byte(sp.DstPort)
	tcp[4], tcp[5], tcp[6], tcp[7] = byte(sp.Seq>>24), byte(sp.Seq>>16), byte(sp.Seq>>8), byte(sp.Seq)
	tcp[12] = byte((20+len(opts))/4) << 4
	tcp[13] = flagSYN
	if sp.ECN {
		tcp[13] |= flagECE | flagCWR
	}
	tcp[14], tcp[15] = byte(sp.Window>>8), byte(sp.Window)
	copy(tcp[20:], opts)

	if sp.Src.Is4() {
		ip := make([]byte, 20)
		ip[0] = 0x45
		n := 20 + len(tcp)
		ip[2], ip[3] = byte(n>>8), byte(n)
		ip[4], ip[5] = byte(sp.IPID>>8), byte(sp.IPID)
		if sp.DF {
			ip[6] = 0x40
		}
		ip[8] = sp.TTL
		ip[9] = 6
		s, d := sp.Src.As4(), sp.Dst.As4()
		copy(ip[12:], s[:])
		copy(ip[16:], d[:])
		return append(ip, tcp...)
	}
	ip := make([]byte, 40)
	ip[0] = 0x60
	ip[4], ip[5] = byte(len(tcp)>>8), byte(len(tcp))
	ip[6] = 6
	ip[7] = sp.TTL
	s, d := sp.Src.As16(), sp.Dst.As16()
	copy(ip[8:], s[:])
	copy(ip[24:], d[:])
	return append(ip, tcp...)
}
