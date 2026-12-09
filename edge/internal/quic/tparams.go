package quic

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"

	"antibot/decision/fingerprint/tlsfp"
)

// Transport-parameter IDs (RFC 9000 18.2) that qtp reports by value.
const (
	tpMaxIdleTimeout            = 0x01
	tpMaxUDPPayloadSize         = 0x03
	tpInitialMaxData            = 0x04
	tpInitialMaxStreamDataBidiL = 0x05
	tpInitialMaxStreamsBidi     = 0x08
	tpActiveConnIDLimit         = 0x0e

	extQUICTransportParams       = 0x0039
	extQUICTransportParamsLegacy = 0xffa5
)

// isGREASEParam reports reserved transport-parameter IDs of the form 31*N+27 (RFC 9000 18.1).
func isGREASEParam(id uint64) bool { return id%31 == 27 }

// QTP computes the transport-parameter fingerprint from a quic_transport_parameters
// extension body: "<12 hex of sha256(sorted non-GREASE ids)>_<idle>_<udp>_<data>_<sdbl>_<streams>_<acid>_<g|n>".
// Reserved GREASE parameter IDs (31*N+27) are random per connection and excluded from the hash; the
// final field is g when any was present. A missing value renders as "-". ok is false when the body
// is not a well-formed parameter list.
func QTP(body []byte) (qtp string, ok bool) {
	vals := map[uint64]uint64{}
	var ids []uint64
	grease := false
	for len(body) > 0 {
		id, n := varint(body)
		if n == 0 {
			return "", false
		}
		body = body[n:]
		l, n := varint(body)
		if n == 0 || uint64(len(body)-n) < l {
			return "", false
		}
		v := body[n : n+int(l)]
		body = body[n+int(l):]
		if isGREASEParam(id) {
			grease = true
			continue
		}
		ids = append(ids, id)
		switch id {
		case tpMaxIdleTimeout, tpMaxUDPPayloadSize, tpInitialMaxData, tpInitialMaxStreamDataBidiL,
			tpInitialMaxStreamsBidi, tpActiveConnIDLimit:
			if x, vn := varint(v); vn == len(v) && vn > 0 {
				vals[id] = x
			}
		}
	}
	// Chromium randomises the order of its transport parameters (and where its GREASE parameter sits),
	// so the hash covers the sorted set of non-GREASE IDs; GREASE presence is reported separately.
	slices.Sort(ids)
	h := sha256.New()
	var tmp [24]byte
	for _, id := range ids {
		h.Write(strconv.AppendUint(tmp[:0], id, 16))
		h.Write([]byte{','})
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	out := make([]byte, 0, 80)
	out = hex.AppendEncode(out, sum[:6])
	for _, id := range [...]uint64{tpMaxIdleTimeout, tpMaxUDPPayloadSize, tpInitialMaxData, tpInitialMaxStreamDataBidiL,
		tpInitialMaxStreamsBidi, tpActiveConnIDLimit} {
		out = append(out, '_')
		if v, has := vals[id]; has {
			out = strconv.AppendUint(out, v, 10)
		} else {
			out = append(out, '-')
		}
	}
	out = append(out, '_')
	if grease {
		out = append(out, 'g')
	} else {
		out = append(out, 'n')
	}
	return string(out), true
}

// Fingerprints derives ja4q and qtp from a reassembled ClientHello handshake
// message (starting at the 0x01 type byte). ja4q is empty if the hello does not
// parse; qtp is empty when the hello carries no transport parameters.
func Fingerprints(clientHello []byte) (ja4q, qtp string) {
	ch, err := tlsfp.Parse(clientHello)
	if err != nil {
		return "", ""
	}
	ja4q = tlsfp.JA4(ch, 'q')
	for _, t := range [...]uint16{extQUICTransportParams, extQUICTransportParamsLegacy} {
		if e, ok := ch.Ext(t); ok {
			if q, ok := QTP(e.Data); ok {
				qtp = q
			}
			break
		}
	}
	return ja4q, qtp
}

// serverName returns the SNI of a ClientHello handshake message, or "".
func serverName(clientHello []byte) string {
	ch, err := tlsfp.Parse(clientHello)
	if err != nil {
		return ""
	}
	return ch.ServerName
}
