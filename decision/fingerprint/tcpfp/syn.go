// Package tcpfp parses TCP SYN packets and infers the sender's operating
// system from them (passive, p0f-style fingerprinting).
//
// The signature table in os.go is authored from first principles and vendor
// documentation; it is not derived from p0f's p0f.fp.
package tcpfp

import (
	"errors"
	"net/netip"
	"strconv"
)

// Parse errors.
var (
	ErrTooShort    = errors.New("tcpfp: packet too short")
	ErrNotIP       = errors.New("tcpfp: not an IPv4/IPv6 packet")
	ErrNotTCP      = errors.New("tcpfp: not a TCP packet")
	ErrFragment    = errors.New("tcpfp: fragmented packet")
	ErrBadHeader   = errors.New("tcpfp: malformed header")
	ErrNotSYN      = errors.New("tcpfp: not a bare SYN")
	ErrTruncatedPT = errors.New("tcpfp: truncated TCP options")
)

// Option layout tokens used in SYN.Layout.
const (
	TokMSS  = "mss"
	TokWS   = "ws"
	TokSACK = "sok"
	TokTS   = "ts"
	TokNOP  = "nop"
	TokEOL  = "eol"
)

// Quirk names reported in SYN.Quirks.
const (
	QuirkDF      = "df"    // IP don't-fragment bit set
	QuirkIDNZ    = "id+"   // DF set but IP ID non-zero (v4)
	QuirkIDZ     = "id-"   // DF clear but IP ID zero (v4)
	QuirkECN     = "ecn"   // ECE|CWR in TCP or non-zero ECN field in IP
	QuirkTS0     = "ts0"   // timestamp option with TSval == 0
	QuirkTSEcr   = "tsecr" // SYN carries non-zero timestamp echo
	QuirkPad     = "pad"   // non-zero bytes after EOL
	QuirkSeq0    = "seq0"  // sequence number zero
	QuirkAck     = "ack"   // non-zero ACK number in a SYN
	QuirkURG     = "urg"   // URG flag or urgent pointer set
	QuirkFlags   = "flags" // unusual extra TCP flags (beyond SYN/ECE/CWR)
	QuirkOptDup  = "dup"   // option present more than once
	QuirkOptLen  = "optlen"
	QuirkTOS     = "tos"  // DSCP bits non-zero
	QuirkFlow    = "flow" // IPv6 flow label non-zero
	QuirkMSSOdd  = "mssodd"
	QuirkNoMSS   = "nomss"
	QuirkWSBig   = "wsbig" // window scale > 14 (invalid per RFC 7323)
	QuirkRSV     = "rsv"   // reserved TCP bits set
	QuirkOptJunk = "junk"  // unknown option kinds present
)

// SYN is a parsed TCP SYN packet.
type SYN struct {
	Version int // 4 or 6
	Src     netip.Addr
	Dst     netip.Addr
	SrcPort uint16
	DstPort uint16

	TTL    uint8 // IPv4 TTL / IPv6 hop limit as observed
	DF     bool  // IPv4 don't-fragment (always false for v6)
	IPID   uint16
	TOS    uint8  // IPv4 TOS / IPv6 traffic class
	Flow   uint32 // IPv6 flow label
	IPLen  int    // IP header length including v6 extension headers
	TotLen int    // IP header + TCP header length (bytes of raw actually used)

	Seq, Ack uint32
	Window   uint16
	Flags    uint8 // TCP flag byte (offset 13)
	ECE, CWR bool
	TCPHdr   int // TCP header length in bytes

	// Options.
	HasMSS    bool
	MSS       uint16
	WScale    int // -1 when absent
	SACKPerm  bool
	HasTS     bool
	TSVal     uint32
	TSEcr     uint32
	OptLen    int    // bytes of TCP options (header length - 20)
	Layout    string // e.g. "mss,sok,ts,nop,ws"
	Quirks    []string
	unknownOp int
}

// HasQuirk reports whether the quirk q was observed.
func (s *SYN) HasQuirk(q string) bool {
	for _, x := range s.Quirks {
		if x == q {
			return true
		}
	}
	return false
}

// TCP flag bits.
const (
	flagFIN = 0x01
	flagSYN = 0x02
	flagRST = 0x04
	flagPSH = 0x08
	flagACK = 0x10
	flagURG = 0x20
	flagECE = 0x40
	flagCWR = 0x80
)

// ParseSYN parses raw (an IPv4 or IPv6 header followed by the TCP header,
// payload optional) and returns the SYN's fields. Only bare SYNs (SYN set,
// ACK/RST/FIN clear) are accepted. It never panics on malformed input.
func ParseSYN(raw []byte) (*SYN, error) {
	if len(raw) < 1 {
		return nil, ErrTooShort
	}
	s := &SYN{WScale: -1}
	var tcp []byte
	switch raw[0] >> 4 {
	case 4:
		if err := s.parseV4(raw, &tcp); err != nil {
			return nil, err
		}
	case 6:
		if err := s.parseV6(raw, &tcp); err != nil {
			return nil, err
		}
	default:
		return nil, ErrNotIP
	}
	if err := s.parseTCP(tcp); err != nil {
		return nil, err
	}
	s.TotLen = s.IPLen + s.TCPHdr
	s.finishQuirks()
	return s, nil
}

func (s *SYN) parseV4(raw []byte, tcp *[]byte) error {
	if len(raw) < 20 {
		return ErrTooShort
	}
	ihl := int(raw[0]&0x0f) * 4
	if ihl < 20 || len(raw) < ihl {
		return ErrBadHeader
	}
	if raw[9] != 6 {
		return ErrNotTCP
	}
	frag := uint16(raw[6])<<8 | uint16(raw[7])
	if frag&0x1fff != 0 || frag&0x2000 != 0 {
		return ErrFragment
	}
	s.Version = 4
	s.TOS = raw[1]
	s.IPID = uint16(raw[4])<<8 | uint16(raw[5])
	s.DF = frag&0x4000 != 0
	s.TTL = raw[8]
	s.Src = netip.AddrFrom4([4]byte(raw[12:16]))
	s.Dst = netip.AddrFrom4([4]byte(raw[16:20]))
	s.IPLen = ihl
	*tcp = raw[ihl:]
	return nil
}

func (s *SYN) parseV6(raw []byte, tcp *[]byte) error {
	if len(raw) < 40 {
		return ErrTooShort
	}
	s.Version = 6
	s.TOS = (raw[0]&0x0f)<<4 | raw[1]>>4
	s.Flow = uint32(raw[1]&0x0f)<<16 | uint32(raw[2])<<8 | uint32(raw[3])
	s.TTL = raw[7]
	s.Src = netip.AddrFrom16([16]byte(raw[8:24]))
	s.Dst = netip.AddrFrom16([16]byte(raw[24:40]))
	nh := raw[6]
	off := 40
	// Skip extension headers (bounded to avoid pathological chains).
	for i := 0; i < 8; i++ {
		switch nh {
		case 6:
			s.IPLen = off
			*tcp = raw[off:]
			return nil
		case 0, 43, 60: // hop-by-hop, routing, destination options
			if len(raw) < off+8 {
				return ErrTooShort
			}
			n := (int(raw[off+1]) + 1) * 8
			if len(raw) < off+n {
				return ErrTooShort
			}
			nh = raw[off]
			off += n
		case 44: // fragment
			if len(raw) < off+8 {
				return ErrTooShort
			}
			fo := uint16(raw[off+2])<<8 | uint16(raw[off+3])
			if fo&0xfff8 != 0 || fo&1 != 0 {
				return ErrFragment
			}
			nh = raw[off]
			off += 8
		case 51: // authentication header: length in 4-octet units minus 2
			if len(raw) < off+8 {
				return ErrTooShort
			}
			n := (int(raw[off+1]) + 2) * 4
			if len(raw) < off+n {
				return ErrTooShort
			}
			nh = raw[off]
			off += n
		default:
			return ErrNotTCP
		}
	}
	return ErrBadHeader
}

func (s *SYN) parseTCP(t []byte) error {
	if len(t) < 20 {
		return ErrTooShort
	}
	doff := int(t[12]>>4) * 4
	if doff < 20 || len(t) < doff {
		return ErrBadHeader
	}
	flags := t[13]
	if flags&flagSYN == 0 || flags&(flagACK|flagRST|flagFIN) != 0 {
		return ErrNotSYN
	}
	s.SrcPort = uint16(t[0])<<8 | uint16(t[1])
	s.DstPort = uint16(t[2])<<8 | uint16(t[3])
	s.Seq = be32(t[4:])
	s.Ack = be32(t[8:])
	s.Flags = flags
	s.ECE = flags&flagECE != 0
	s.CWR = flags&flagCWR != 0
	s.Window = uint16(t[14])<<8 | uint16(t[15])
	s.TCPHdr = doff
	s.OptLen = doff - 20
	s.parseOptions(t[20:doff])
	s.addTCPQuirks(t)
	return nil
}

func be32(b []byte) uint32 {
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func (s *SYN) parseOptions(o []byte) {
	var layout [64]byte
	lay := layout[:0]
	add := func(tok string) {
		if len(lay) > 0 {
			lay = append(lay, ',')
		}
		lay = append(lay, tok...)
	}
	seen := 0 // bit set for mss/ws/sok/ts
	dup := false
	mark := func(bit int) {
		if seen&bit != 0 {
			dup = true
		}
		seen |= bit
	}
	truncated := false
	for i := 0; i < len(o); {
		k := o[i]
		if k == 0 { // EOL
			add(TokEOL)
			for _, b := range o[i+1:] {
				if b != 0 {
					s.addQuirk(QuirkPad)
					break
				}
			}
			break
		}
		if k == 1 {
			add(TokNOP)
			i++
			continue
		}
		if i+1 >= len(o) {
			truncated = true
			break
		}
		l := int(o[i+1])
		if l < 2 || i+l > len(o) {
			truncated = true
			break
		}
		body := o[i+2 : i+l]
		switch {
		case k == 2 && l == 4:
			mark(1)
			s.HasMSS = true
			s.MSS = uint16(body[0])<<8 | uint16(body[1])
			add(TokMSS)
		case k == 3 && l == 3:
			mark(2)
			s.WScale = int(body[0])
			add(TokWS)
		case k == 4 && l == 2:
			mark(4)
			s.SACKPerm = true
			add(TokSACK)
		case k == 8 && l == 10:
			mark(8)
			s.HasTS = true
			s.TSVal = be32(body)
			s.TSEcr = be32(body[4:])
			add(TokTS)
		default:
			s.unknownOp++
			add("?" + strconv.Itoa(int(k)))
		}
		i += l
	}
	if truncated {
		add("!")
		s.addQuirk(QuirkOptLen)
	}
	if dup {
		s.addQuirk(QuirkOptDup)
	}
	s.Layout = string(lay)
}

func (s *SYN) addQuirk(q string) {
	if !s.HasQuirk(q) {
		s.Quirks = append(s.Quirks, q)
	}
}

func (s *SYN) addTCPQuirks(t []byte) {
	if s.HasTS && s.TSVal == 0 {
		s.addQuirk(QuirkTS0)
	}
	if s.HasTS && s.TSEcr != 0 {
		s.addQuirk(QuirkTSEcr)
	}
	if s.Seq == 0 {
		s.addQuirk(QuirkSeq0)
	}
	if s.Ack != 0 {
		s.addQuirk(QuirkAck)
	}
	if s.Flags&flagURG != 0 || (t[18] != 0 || t[19] != 0) {
		s.addQuirk(QuirkURG)
	}
	if s.Flags&(flagPSH|flagURG) != 0 {
		s.addQuirk(QuirkFlags)
	}
	if t[12]&0x0e != 0 {
		s.addQuirk(QuirkRSV)
	}
	if s.unknownOp > 0 {
		s.addQuirk(QuirkOptJunk)
	}
	if s.WScale > 14 {
		s.addQuirk(QuirkWSBig)
	}
	if !s.HasMSS {
		s.addQuirk(QuirkNoMSS)
	} else if s.MSS&1 != 0 {
		s.addQuirk(QuirkMSSOdd)
	}
}

// finishQuirks adds the IP-layer quirks. It is separate from the TCP quirks
// so that the final slice is ordered deterministically by Signature.
func (s *SYN) finishQuirks() {
	if s.DF {
		s.addQuirk(QuirkDF)
		if s.IPID != 0 {
			s.addQuirk(QuirkIDNZ)
		}
	} else if s.Version == 4 && s.IPID == 0 {
		s.addQuirk(QuirkIDZ)
	}
	if s.ECE || s.CWR || s.TOS&0x03 != 0 {
		s.addQuirk(QuirkECN)
	}
	if s.TOS>>2 != 0 {
		s.addQuirk(QuirkTOS)
	}
	if s.Flow != 0 {
		s.addQuirk(QuirkFlow)
	}
}
