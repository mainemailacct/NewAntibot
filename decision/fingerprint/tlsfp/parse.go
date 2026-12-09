// Package tlsfp parses raw TLS ClientHello messages, computes the JA3 and JA4
// (TLS client) fingerprints and classifies the client's TLS stack family.
//
// Only JA3 (Salesforce, BSD) and JA4 (FoxIO, BSD-3 for the TLS-client method)
// are implemented. JA4H/JA4T/JA4S and other JA4+ methods are deliberately not.
package tlsfp

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Extension type codes used by this package.
const (
	ExtServerName          uint16 = 0x0000
	ExtStatusRequest       uint16 = 0x0005
	ExtSupportedGroups     uint16 = 0x000a
	ExtECPointFormats      uint16 = 0x000b
	ExtSignatureAlgorithms uint16 = 0x000d
	ExtALPN                uint16 = 0x0010
	ExtSCT                 uint16 = 0x0012
	ExtPadding             uint16 = 0x0015
	ExtExtendedMasterSec   uint16 = 0x0017
	ExtCompressCert        uint16 = 0x001b
	ExtRecordSizeLimit     uint16 = 0x001c
	ExtDelegatedCreds      uint16 = 0x0022
	ExtSessionTicket       uint16 = 0x0023
	ExtPreSharedKey        uint16 = 0x0029
	ExtSupportedVersions   uint16 = 0x002b
	ExtPSKModes            uint16 = 0x002d
	ExtKeyShare            uint16 = 0x0033
	ExtALPSOld             uint16 = 0x4469
	ExtALPS                uint16 = 0x44cd
	ExtECH                 uint16 = 0xfe0d
	ExtRenegotiationInfo   uint16 = 0xff01
)

// Extension is one raw ClientHello extension, in wire order.
type Extension struct {
	Type uint16
	Data []byte // sub-slice of the input; do not retain beyond the input's lifetime
}

// ClientHello is a parsed TLS ClientHello. Slices of decoded values alias
// freshly allocated memory; Extension.Data and SessionID alias the input.
type ClientHello struct {
	LegacyVersion      uint16
	SessionID          []byte
	CipherSuites       []uint16 // wire order, GREASE included
	CompressionMethods []byte
	Extensions         []Extension // wire order, GREASE included

	// Decoded extensions (nil/zero when absent or undecodable).
	ServerName           string
	ALPN                 []string
	SupportedGroups      []uint16
	ECPointFormats       []uint8
	SignatureAlgorithms  []uint16
	SupportedVersions    []uint16
	KeyShareGroups       []uint16
	PSKModes             []uint8
	CompressCert         []uint16
	ALPS                 []string // protocols listed in application_settings (either codepoint)
	ALPSCodepoint        uint16   // 0x4469, 0x44cd or 0
	ECHType              int      // -1 absent; 0 outer, 1 inner (ECHConfigId payload type)
	ECHPayloadLen        int      // total length of the ECH extension body (0 when absent)
	RecordSizeLimit      uint16
	DelegatedCredentials []uint16
	PaddingLen           int // -1 when the padding extension is absent
}

// Errors returned by Parse.
var (
	ErrTruncated = errors.New("tlsfp: truncated client hello")
	ErrNotHello  = errors.New("tlsfp: not a client hello")
	ErrMalformed = errors.New("tlsfp: malformed client hello")
)

// IsGREASE reports whether v is a GREASE value (RFC 8701).
func IsGREASE(v uint16) bool {
	return v&0x0f0f == 0x0a0a && byte(v>>8) == byte(v)
}

type reader struct {
	b   []byte
	err error
}

func (r *reader) take(n int) []byte {
	if r.err != nil {
		return nil
	}
	if n < 0 || n > len(r.b) {
		r.err = ErrTruncated
		return nil
	}
	out := r.b[:n:n]
	r.b = r.b[n:]
	return out
}

func (r *reader) u8() int {
	b := r.take(1)
	if b == nil {
		return 0
	}
	return int(b[0])
}

func (r *reader) u16() int {
	b := r.take(2)
	if b == nil {
		return 0
	}
	return int(binary.BigEndian.Uint16(b))
}

func (r *reader) u24() int {
	b := r.take(3)
	if b == nil {
		return 0
	}
	return int(b[0])<<16 | int(b[1])<<8 | int(b[2])
}

// Parse parses a handshake message starting at the handshake type byte (0x01).
// It never panics on malformed input. Trailing bytes after the handshake
// message are ignored. Malformed extension bodies leave the corresponding
// decoded field empty rather than failing the whole parse.
func Parse(raw []byte) (*ClientHello, error) {
	r := reader{b: raw}
	if len(raw) == 0 {
		return nil, ErrTruncated
	}
	if r.u8() != 0x01 {
		return nil, ErrNotHello
	}
	n := r.u24()
	body := r.take(n)
	if r.err != nil {
		return nil, r.err
	}
	b := reader{b: body}
	ch := &ClientHello{ECHType: -1, PaddingLen: -1}
	ch.LegacyVersion = uint16(b.u16())
	b.take(32) // random
	sidLen := b.u8()
	ch.SessionID = b.take(sidLen)
	csLen := b.u16()
	cs := b.take(csLen)
	if b.err != nil {
		return nil, b.err
	}
	if csLen%2 != 0 {
		return nil, fmt.Errorf("%w: odd cipher suite list length", ErrMalformed)
	}
	ch.CipherSuites = make([]uint16, csLen/2)
	for i := range ch.CipherSuites {
		ch.CipherSuites[i] = binary.BigEndian.Uint16(cs[2*i:])
	}
	cmLen := b.u8()
	ch.CompressionMethods = b.take(cmLen)
	if b.err != nil {
		return nil, b.err
	}
	if len(b.b) == 0 { // no extensions (TLS 1.0-1.2 legacy clients)
		return ch, nil
	}
	extLen := b.u16()
	ext := b.take(extLen)
	if b.err != nil {
		return nil, b.err
	}
	// Count extensions first for a single bounded allocation.
	cnt := 0
	for p := ext; len(p) >= 4; {
		l := int(binary.BigEndian.Uint16(p[2:]))
		if 4+l > len(p) {
			return nil, fmt.Errorf("%w: extension overruns block", ErrMalformed)
		}
		p = p[4+l:]
		cnt++
	}
	ch.Extensions = make([]Extension, 0, cnt)
	for p := ext; len(p) >= 4; {
		t := binary.BigEndian.Uint16(p)
		l := int(binary.BigEndian.Uint16(p[2:]))
		ch.Extensions = append(ch.Extensions, Extension{Type: t, Data: p[4 : 4+l : 4+l]})
		p = p[4+l:]
	}
	for _, e := range ch.Extensions {
		ch.decode(e)
	}
	return ch, nil
}

// Has reports whether the ClientHello carries extension type t.
func (ch *ClientHello) Has(t uint16) bool {
	for i := range ch.Extensions {
		if ch.Extensions[i].Type == t {
			return true
		}
	}
	return false
}

// Ext returns the first extension of type t.
func (ch *ClientHello) Ext(t uint16) (Extension, bool) {
	for i := range ch.Extensions {
		if ch.Extensions[i].Type == t {
			return ch.Extensions[i], true
		}
	}
	return Extension{}, false
}

func u16list(d []byte, lenPrefix int) []uint16 {
	r := reader{b: d}
	var n int
	if lenPrefix == 2 {
		n = r.u16()
	} else {
		n = r.u8()
	}
	l := r.take(n)
	if r.err != nil || n%2 != 0 {
		return nil
	}
	out := make([]uint16, n/2)
	for i := range out {
		out[i] = binary.BigEndian.Uint16(l[2*i:])
	}
	return out
}

func (ch *ClientHello) decode(e Extension) {
	d := e.Data
	switch e.Type {
	case ExtServerName:
		r := reader{b: d}
		l := reader{b: r.take(r.u16())}
		for len(l.b) > 0 && l.err == nil {
			typ := l.u8()
			name := l.take(l.u16())
			if l.err == nil && typ == 0 && ch.ServerName == "" {
				ch.ServerName = string(name)
			}
		}
	case ExtALPN:
		r := reader{b: d}
		l := reader{b: r.take(r.u16())}
		if r.err != nil {
			return
		}
		for len(l.b) > 0 && l.err == nil {
			p := l.take(l.u8())
			if l.err == nil {
				ch.ALPN = append(ch.ALPN, string(p))
			}
		}
	case ExtSupportedGroups:
		ch.SupportedGroups = u16list(d, 2)
	case ExtECPointFormats:
		if len(d) >= 1 && int(d[0]) == len(d)-1 {
			ch.ECPointFormats = append([]uint8(nil), d[1:]...)
		}
	case ExtSignatureAlgorithms:
		ch.SignatureAlgorithms = u16list(d, 2)
	case ExtSupportedVersions:
		ch.SupportedVersions = u16list(d, 1)
	case ExtKeyShare:
		r := reader{b: d}
		l := reader{b: r.take(r.u16())}
		if r.err != nil {
			return
		}
		for len(l.b) > 0 && l.err == nil {
			g := l.u16()
			l.take(l.u16())
			if l.err == nil {
				ch.KeyShareGroups = append(ch.KeyShareGroups, uint16(g))
			}
		}
	case ExtPSKModes:
		if len(d) >= 1 && int(d[0]) == len(d)-1 {
			ch.PSKModes = append([]uint8(nil), d[1:]...)
		}
	case ExtCompressCert:
		ch.CompressCert = u16list(d, 1)
	case ExtALPSOld, ExtALPS:
		r := reader{b: d}
		l := reader{b: r.take(r.u16())}
		if r.err != nil {
			return
		}
		if ch.ALPSCodepoint == 0 {
			ch.ALPSCodepoint = e.Type
		}
		for len(l.b) > 0 && l.err == nil {
			p := l.take(l.u8())
			if l.err == nil {
				ch.ALPS = append(ch.ALPS, string(p))
			}
		}
	case ExtECH:
		if len(d) >= 1 {
			ch.ECHType = int(d[0])
			ch.ECHPayloadLen = len(d)
		}
	case ExtRecordSizeLimit:
		if len(d) == 2 {
			ch.RecordSizeLimit = binary.BigEndian.Uint16(d)
		}
	case ExtDelegatedCreds:
		ch.DelegatedCredentials = u16list(d, 2)
	case ExtPadding:
		ch.PaddingLen = len(d)
	}
}

// MaxVersion returns the highest non-GREASE version offered in
// supported_versions, or the legacy version when that extension is absent.
func (ch *ClientHello) MaxVersion() uint16 {
	var max uint16
	for _, v := range ch.SupportedVersions {
		if !IsGREASE(v) && v > max {
			max = v
		}
	}
	if max == 0 {
		return ch.LegacyVersion
	}
	return max
}
