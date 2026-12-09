package signal

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
)

// HashIP returns lowercase hex(HMAC-SHA256(key, canonical IP))[:32], where
// canonical is netip.Addr.String() after Unmap(). Identical to the TS hashIp
// in @antibot/contracts (see contracts/test-vectors/iphash.json).
func HashIP(key []byte, ip netip.Addr) string {
	m := hmac.New(sha256.New, key)
	var buf [64]byte
	m.Write(ip.Unmap().AppendTo(buf[:0]))
	var sum [sha256.Size]byte
	return hex.EncodeToString(m.Sum(sum[:0]))[:32]
}
