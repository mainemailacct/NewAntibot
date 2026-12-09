// Package h2fp computes HTTP/2 client fingerprints: the Akamai HTTP/2
// fingerprint format (from Akamai's published research "Passive Fingerprinting
// of HTTP/2 Clients") and our own header-order fingerprint, and matches them
// against per-browser-family profiles. JA4H (FoxIO License) is deliberately not
// implemented.
package h2fp

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"

	"antibot/decision/signal"
)

// HTTP/2 frame type codes (RFC 9113 §6).
const (
	frameHeaders      = 0x1
	framePriority     = 0x2
	frameSettings     = 0x4
	frameWindowUpdate = 0x8

	flagAck = 0x1
)

// Errors returned by Akamai.
var (
	ErrNoSettings   = errors.New("h2fp: no SETTINGS frame")
	ErrNoPseudoHdrs = errors.New("h2fp: no pseudo-header order")
	ErrMalformed    = errors.New("h2fp: malformed frame payload")
)

// Akamai returns the Akamai HTTP/2 fingerprint
// "SETTINGS|WINDOW_UPDATE|PRIORITY|PSEUDO_ORDER", for example
// "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p".
//
//   - SETTINGS: "id:value" pairs of the client's first non-ACK SETTINGS frame,
//     in client order, joined by ';'.
//   - WINDOW_UPDATE: increment of the first connection-level (stream 0)
//     WINDOW_UPDATE, or "00" when absent.
//   - PRIORITY: standalone PRIORITY frames as "stream:exclusive:dep:weight"
//     (weight 1..256, i.e. wire value + 1) joined by ',', or "0".
//   - PSEUDO_ORDER: one letter per pseudo-header (m=:method a=:authority
//     s=:scheme p=:path) in request order, joined by ','.
//
// Frames after the first HEADERS frame are ignored.
func Akamai(frames []signal.H2Frame, pseudoOrder []string) (string, error) {
	var settings, prio []byte
	haveSettings := false
	wu := "00"
	haveWU := false
	for i := range frames {
		f := &frames[i]
		if f.Type == frameHeaders {
			break
		}
		switch {
		case f.Type == frameSettings && f.Flags&flagAck == 0 && !haveSettings:
			if len(f.Payload)%6 != 0 {
				return "", ErrMalformed
			}
			haveSettings = true
			for o := 0; o+6 <= len(f.Payload); o += 6 {
				if o > 0 {
					settings = append(settings, ';')
				}
				id := uint16(f.Payload[o])<<8 | uint16(f.Payload[o+1])
				val := uint32(f.Payload[o+2])<<24 | uint32(f.Payload[o+3])<<16 | uint32(f.Payload[o+4])<<8 | uint32(f.Payload[o+5])
				settings = strconv.AppendUint(settings, uint64(id), 10)
				settings = append(settings, ':')
				settings = strconv.AppendUint(settings, uint64(val), 10)
			}
		case f.Type == frameWindowUpdate && f.StreamID == 0 && !haveWU:
			if len(f.Payload) != 4 {
				return "", ErrMalformed
			}
			inc := (uint32(f.Payload[0])<<24 | uint32(f.Payload[1])<<16 | uint32(f.Payload[2])<<8 | uint32(f.Payload[3])) & 0x7fffffff
			wu = strconv.FormatUint(uint64(inc), 10)
			haveWU = true
		case f.Type == framePriority:
			if len(f.Payload) != 5 {
				return "", ErrMalformed
			}
			dep := uint32(f.Payload[0])<<24 | uint32(f.Payload[1])<<16 | uint32(f.Payload[2])<<8 | uint32(f.Payload[3])
			excl := byte('0')
			if dep&0x80000000 != 0 {
				excl = '1'
			}
			if len(prio) > 0 {
				prio = append(prio, ',')
			}
			prio = strconv.AppendUint(prio, uint64(f.StreamID), 10)
			prio = append(prio, ':', excl, ':')
			prio = strconv.AppendUint(prio, uint64(dep&0x7fffffff), 10)
			prio = append(prio, ':')
			prio = strconv.AppendUint(prio, uint64(f.Payload[4])+1, 10)
		}
	}
	if !haveSettings {
		return "", ErrNoSettings
	}
	ps := pseudoLetters(pseudoOrder)
	if ps == "" {
		return "", ErrNoPseudoHdrs
	}
	if len(prio) == 0 {
		prio = []byte{'0'}
	}
	var b strings.Builder
	b.Grow(len(settings) + len(wu) + len(prio) + len(ps) + 3)
	b.Write(settings)
	b.WriteByte('|')
	b.WriteString(wu)
	b.WriteByte('|')
	b.Write(prio)
	b.WriteByte('|')
	b.WriteString(ps)
	return b.String(), nil
}

func pseudoLetters(order []string) string {
	var buf [8]byte
	n := 0
	for _, p := range order {
		var c byte
		switch p {
		case ":method":
			c = 'm'
		case ":authority":
			c = 'a'
		case ":scheme":
			c = 's'
		case ":path":
			c = 'p'
		default:
			continue
		}
		if n > 0 {
			if n+2 > len(buf) {
				break
			}
			buf[n] = ','
			n++
		}
		buf[n] = c
		n++
	}
	return string(buf[:n])
}

// HeaderOrder returns the canonical header-order fingerprint: lowercase header
// names in wire order joined by ',', excluding pseudo-headers and any
// "x-ab-test-*" dev header. Repeated names are kept (they carry order info).
func HeaderOrder(headers []signal.Header) string {
	var b strings.Builder
	first := true
	for i := range headers {
		name := headers[i].Name
		if name == "" || name[0] == ':' || hasPrefixFold(name, "x-ab-test-") {
			continue
		}
		if !first {
			b.WriteByte(',')
		}
		first = false
		for j := 0; j < len(name); j++ {
			c := name[j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			b.WriteByte(c)
		}
	}
	return b.String()
}

// Hash returns a short (12 hex chars) stable hash of a fingerprint string.
func Hash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:6])
}

func hasPrefixFold(s, lowerPrefix string) bool {
	if len(s) < len(lowerPrefix) {
		return false
	}
	for i := 0; i < len(lowerPrefix); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lowerPrefix[i] {
			return false
		}
	}
	return true
}
