package tlsfp

import (
	"crypto/md5" //nolint:gosec // JA3 is defined as MD5; not used for security.
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
)

// JA3 returns the JA3 string and its MD5 hex digest (Salesforce JA3 spec:
// version,ciphers,extensions,curves,point-formats with GREASE removed).
func JA3(ch *ClientHello) (full string, md5hex string) {
	var sb strings.Builder
	sb.Grow(256)
	sb.WriteString(strconv.Itoa(int(ch.LegacyVersion)))
	sb.WriteByte(',')
	first := true
	for _, c := range ch.CipherSuites {
		if IsGREASE(c) {
			continue
		}
		if !first {
			sb.WriteByte('-')
		}
		first = false
		sb.WriteString(strconv.Itoa(int(c)))
	}
	sb.WriteByte(',')
	first = true
	for _, e := range ch.Extensions {
		if IsGREASE(e.Type) {
			continue
		}
		if !first {
			sb.WriteByte('-')
		}
		first = false
		sb.WriteString(strconv.Itoa(int(e.Type)))
	}
	sb.WriteByte(',')
	first = true
	for _, g := range ch.SupportedGroups {
		if IsGREASE(g) {
			continue
		}
		if !first {
			sb.WriteByte('-')
		}
		first = false
		sb.WriteString(strconv.Itoa(int(g)))
	}
	sb.WriteByte(',')
	for i, p := range ch.ECPointFormats {
		if i > 0 {
			sb.WriteByte('-')
		}
		sb.WriteString(strconv.Itoa(int(p)))
	}
	full = sb.String()
	sum := md5.Sum([]byte(full)) //nolint:gosec
	return full, hex.EncodeToString(sum[:])
}

func hex4(dst []byte, v uint16) []byte {
	const h = "0123456789abcdef"
	return append(dst, h[v>>12], h[(v>>8)&15], h[(v>>4)&15], h[v&15])
}

func sort16(a []uint16) {
	for i := 1; i < len(a); i++ { // insertion sort: lists are short, avoids sort allocs
		v := a[i]
		j := i - 1
		for ; j >= 0 && a[j] > v; j-- {
			a[j+1] = a[j]
		}
		a[j+1] = v
	}
}

func joinHex(dst []byte, vs []uint16) []byte {
	for i, v := range vs {
		if i > 0 {
			dst = append(dst, ',')
		}
		dst = hex4(dst, v)
	}
	return dst
}

func trunc12(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:6])
}

const emptyHash = "000000000000"

func ja4Version(v uint16) string {
	switch v {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	case 0x0300:
		return "s3"
	case 0x0002:
		return "s2"
	case 0xfeff:
		return "d1"
	case 0xfefd:
		return "d2"
	case 0xfefc:
		return "d3"
	}
	return "00"
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// ja4ALPN returns the two-character ALPN code of the first ALPN value.
func ja4ALPN(alpn []string) (byte, byte) {
	if len(alpn) == 0 || alpn[0] == "" {
		return '0', '0'
	}
	v := alpn[0]
	f, l := v[0], v[len(v)-1]
	if isAlnum(f) && isAlnum(l) {
		return f, l
	}
	const h = "0123456789abcdef"
	return h[f>>4], h[l&15]
}

func two(dst []byte, n int) []byte {
	if n > 99 {
		n = 99
	}
	return append(dst, byte('0'+n/10), byte('0'+n%10))
}

// ja4Parts computes the three JA4 sections. When raw is true the c and b
// sections are the sorted, comma separated lists instead of hashes. When
// original is true the lists keep wire order (JA4_o / JA4_ro).
func ja4Parts(ch *ClientHello, transport byte, raw, original bool) string {
	ciphers := make([]uint16, 0, len(ch.CipherSuites))
	for _, c := range ch.CipherSuites {
		if !IsGREASE(c) {
			ciphers = append(ciphers, c)
		}
	}
	nExt, nHashable := 0, 0
	exts := make([]uint16, 0, len(ch.Extensions))
	for _, e := range ch.Extensions {
		if IsGREASE(e.Type) {
			continue
		}
		nExt++
		if e.Type == ExtServerName || e.Type == ExtALPN {
			if !original {
				continue
			}
		} else {
			nHashable++
		}
		exts = append(exts, e.Type)
	}
	// In original (_o) mode SNI/ALPN are kept in the hashed extension list.
	if !original {
		sort16(ciphers)
		sort16(exts)
	}
	sig := make([]uint16, 0, len(ch.SignatureAlgorithms))
	for _, s := range ch.SignatureAlgorithms {
		if !IsGREASE(s) {
			sig = append(sig, s)
		}
	}

	buf := make([]byte, 0, 128)
	buf = append(buf, transport)
	buf = append(buf, ja4Version(ch.MaxVersion())...)
	if ch.Has(ExtServerName) {
		buf = append(buf, 'd')
	} else {
		buf = append(buf, 'i')
	}
	buf = two(buf, len(ciphers))
	buf = two(buf, nExt)
	a, b := ja4ALPN(ch.ALPN)
	buf = append(buf, a, b, '_')

	cs := joinHex(make([]byte, 0, 6*len(ciphers)), ciphers)
	es := joinHex(make([]byte, 0, 6*len(exts)+6*len(sig)+1), exts)
	if len(sig) > 0 && len(exts) > 0 {
		es = append(es, '_')
		es = joinHex(es, sig)
	}
	if raw {
		buf = append(buf, cs...)
		buf = append(buf, '_')
		buf = append(buf, es...)
		return string(buf)
	}
	if len(ciphers) == 0 {
		buf = append(buf, emptyHash...)
	} else {
		buf = append(buf, trunc12(cs)...)
	}
	buf = append(buf, '_')
	if nHashable == 0 { // matches the reference: SNI/ALPN alone do not count
		buf = append(buf, emptyHash...)
	} else {
		buf = append(buf, trunc12(es)...)
	}
	return string(buf)
}

// JA4 returns the FoxIO JA4 (TLS client) fingerprint: a_b_c. transport is 't'
// (TCP) or 'q' (QUIC).
func JA4(ch *ClientHello, transport byte) string { return ja4Parts(ch, transport, false, false) }

// JA4Raw returns JA4_r: the sorted, unhashed form.
func JA4Raw(ch *ClientHello, transport byte) string { return ja4Parts(ch, transport, true, false) }

// JA4Original returns JA4_o: hashes over the wire-ordered lists (SNI/ALPN kept).
func JA4Original(ch *ClientHello, transport byte) string {
	return ja4Parts(ch, transport, false, true)
}

// JA4RawOriginal returns JA4_ro: wire-ordered, unhashed.
func JA4RawOriginal(ch *ClientHello, transport byte) string {
	return ja4Parts(ch, transport, true, true)
}
