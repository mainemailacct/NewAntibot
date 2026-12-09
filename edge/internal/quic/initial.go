// Package quic captures QUIC client fingerprints (JA4 with transport "q" and
// the transport-parameter fingerprint "qtp") from the client's Initial
// packets, and serves HTTP/3 on a UDP socket wrapped to feed that capture.
//
// The capture is passive: it decrypts Initial packets with the keys every
// observer can derive (RFC 9001 section 5.2), reassembles the ClientHello from
// CRYPTO frames and never touches, delays or drops the datagram. All failures
// leave the capture empty.
package quic

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// QUIC versions with Initial secrets this package can derive.
const (
	Version1 uint32 = 0x00000001
	Version2 uint32 = 0x6b3343cf
)

var (
	saltV1 = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	saltV2 = []byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}
)

// Parse errors. They are internal signals only: callers treat any error as "no capture".
var (
	errNotInitial = errors.New("quic: not a client initial")
	errShort      = errors.New("quic: truncated packet")
	errDecrypt    = errors.New("quic: initial decryption failed")
)

// Fragment is one CRYPTO frame payload of an Initial packet.
type Fragment struct {
	Offset uint64
	Data   []byte
}

// Initial is a decrypted client Initial packet.
type Initial struct {
	Version uint32
	DCID    []byte
	SCID    []byte
	// Crypto holds the CRYPTO frames in packet order; Data aliases the scratch buffer passed to ParseInitial.
	Crypto []Fragment
}

// hmacSHA256 is HMAC-SHA-256 for keys and messages short enough for stack buffers (all inputs here are <= 64 and <= 80 bytes).
func hmacSHA256(key, msg []byte) [sha256.Size]byte {
	var ipad, opad [64]byte
	copy(ipad[:], key)
	copy(opad[:], key)
	for i := range ipad {
		ipad[i] ^= 0x36
		opad[i] ^= 0x5c
	}
	var in [64 + 96]byte
	n := copy(in[:], ipad[:])
	n += copy(in[n:], msg)
	inner := sha256.Sum256(in[:n])
	var out [64 + sha256.Size]byte
	copy(out[:], opad[:])
	copy(out[64:], inner[:])
	return sha256.Sum256(out[:])
}

// expandLabel is HKDF-Expand-Label of TLS 1.3 with an empty context for outputs of at most 32 bytes
// (a single HKDF-Expand block).
func expandLabel(secret []byte, label string, n int) []byte {
	var info [2 + 1 + 6 + 16 + 1 + 1]byte
	i := 0
	info[i], info[i+1], info[i+2] = byte(n>>8), byte(n), byte(6+len(label))
	i += 3
	i += copy(info[i:], "tls13 ")
	i += copy(info[i:], label)
	info[i] = 0   // empty context
	info[i+1] = 1 // HKDF-Expand counter
	i += 2
	t := hmacSHA256(secret, info[:i])
	return append([]byte(nil), t[:n]...)
}

// initialKeys derives the client Initial AEAD key, IV and header-protection key.
func initialKeys(version uint32, dcid []byte) (key, iv, hp []byte, err error) {
	salt, lblKey, lblIV, lblHP := saltV1, "quic key", "quic iv", "quic hp"
	if version == Version2 {
		salt, lblKey, lblIV, lblHP = saltV2, "quicv2 key", "quicv2 iv", "quicv2 hp"
	}
	prk := hmacSHA256(salt, dcid) // HKDF-Extract
	cs := expandLabel(prk[:], "client in", 32)
	return expandLabel(cs, lblKey, 16), expandLabel(cs, lblIV, 12), expandLabel(cs, lblHP, 16), nil
}

func varint(b []byte) (v uint64, n int) {
	if len(b) == 0 {
		return 0, 0
	}
	n = 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0
	}
	v = uint64(b[0] & 0x3f)
	for i := 1; i < n; i++ {
		v = v<<8 | uint64(b[i])
	}
	return v, n
}

// LongHeaderDCID returns the destination connection ID of a QUIC v1/v2 client
// Initial datagram without decrypting it; ok is false for anything else. It is
// the cheap pre-filter run on every datagram.
func LongHeaderDCID(p []byte) (dcid []byte, version uint32, ok bool) {
	if len(p) < 1200 || p[0]&0x80 == 0 { // clients pad Initial datagrams to >= 1200 bytes (RFC 9000 14.1)
		return nil, 0, false
	}
	version = binary.BigEndian.Uint32(p[1:5])
	switch version {
	case Version1:
		if (p[0]>>4)&3 != 0 {
			return nil, 0, false
		}
	case Version2:
		if (p[0]>>4)&3 != 1 {
			return nil, 0, false
		}
	default:
		return nil, 0, false
	}
	dl := int(p[5])
	if dl == 0 || dl > 20 || len(p) < 6+dl+1 {
		return nil, 0, false
	}
	return p[6 : 6+dl], version, true
}

// ParseInitial decrypts the first packet of datagram dg as a client Initial.
// buf is scratch space: it must be at least len(dg) long (dg itself is never
// modified, because it belongs to the QUIC stack). Returned fragments alias buf.
func ParseInitial(dg, buf []byte) (*Initial, error) {
	dcid, version, ok := LongHeaderDCID(dg)
	if !ok {
		return nil, errNotInitial
	}
	p := dg
	off := 6 + len(dcid)
	scidLen := int(p[off])
	off++
	if scidLen > 20 || len(p) < off+scidLen {
		return nil, errShort
	}
	scid := p[off : off+scidLen]
	off += scidLen
	tokLen, n := varint(p[off:])
	if n == 0 || uint64(len(p)-off-n) < tokLen {
		return nil, errShort
	}
	off += n + int(tokLen)
	plen, n := varint(p[off:])
	if n == 0 || plen > uint64(len(p)-off-n) || plen < 20 {
		return nil, errShort
	}
	off += n
	pnOff := off
	end := off + int(plen)

	key, iv, hpKey, err := initialKeys(version, dcid)
	if err != nil {
		return nil, errDecrypt
	}
	// Work on a private copy of this packet.
	pkt := buf[:end]
	copy(pkt, p[:end])
	if pnOff+4+16 > end {
		return nil, errShort
	}
	hb, err := aes.NewCipher(hpKey)
	if err != nil {
		return nil, errDecrypt
	}
	var mask [16]byte
	hb.Encrypt(mask[:], pkt[pnOff+4:pnOff+20])
	pkt[0] ^= mask[0] & 0x0f
	pnLen := int(pkt[0]&3) + 1
	var pn uint64
	for i := 0; i < pnLen; i++ {
		pkt[pnOff+i] ^= mask[1+i]
		pn = pn<<8 | uint64(pkt[pnOff+i])
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, errDecrypt
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, errDecrypt
	}
	var nonce [12]byte
	copy(nonce[:], iv)
	for i := 0; i < 8; i++ {
		nonce[11-i] ^= byte(pn >> (8 * i))
	}
	hdrEnd := pnOff + pnLen
	pt, err := aead.Open(pkt[hdrEnd:hdrEnd], nonce[:], pkt[hdrEnd:end], pkt[:hdrEnd])
	if err != nil {
		return nil, errDecrypt
	}
	in := &Initial{Version: version, DCID: dcid, SCID: scid}
	in.Crypto = parseFrames(pt, in.Crypto)
	return in, nil
}

// parseFrames extracts CRYPTO frames; it stops at the first frame type an
// Initial packet may not carry or that it cannot skip.
func parseFrames(b []byte, out []Fragment) []Fragment {
	for len(b) > 0 {
		if b[0] == 0x00 { // PADDING runs fill most of an Initial packet
			b = b[1:]
			for len(b) > 0 && b[0] == 0x00 {
				b = b[1:]
			}
			continue
		}
		t, n := varint(b)
		if n == 0 {
			return out
		}
		b = b[n:]
		switch t {
		case 0x00, 0x01: // PADDING, PING
		case 0x02, 0x03: // ACK (+ECN counts)
			var rangeCount uint64
			for i := 0; i < 4; i++ { // largest, delay, range count, first range
				v, n := varint(b)
				if n == 0 {
					return out
				}
				if i == 2 {
					rangeCount = v
				}
				b = b[n:]
			}
			skip := 2 * rangeCount
			if t == 0x03 {
				skip += 3
			}
			if skip > 64 {
				return out
			}
			for i := uint64(0); i < skip; i++ {
				_, n := varint(b)
				if n == 0 {
					return out
				}
				b = b[n:]
			}
		case 0x06:
			o, n1 := varint(b)
			if n1 == 0 {
				return out
			}
			l, n2 := varint(b[n1:])
			if n2 == 0 || uint64(len(b)-n1-n2) < l {
				return out
			}
			out = append(out, Fragment{Offset: o, Data: b[n1+n2 : n1+n2+int(l)]})
			b = b[n1+n2+int(l):]
		default:
			return out
		}
	}
	return out
}
