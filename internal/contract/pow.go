package contract

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"math/bits"

	"golang.org/x/crypto/argon2"
)

// Argon2id PoW parameters (architecture 16.3).
const (
	argonTime    = 1
	argonMemKiB  = 1024
	argonThreads = 1
	argonKeyLen  = 32
)

// PowThresholds are the risk cut-offs bits are scaled between.
type PowThresholds struct{ Challenge, Bot float64 }

// LeadingZeroBits counts the leading zero bits of digest.
func LeadingZeroBits(digest []byte) int {
	n := 0
	for _, b := range digest {
		if b == 0 {
			n += 8
			continue
		}
		return n + bits.LeadingZeros8(b)
	}
	return n
}

func powNonce(nonce uint64) [8]byte {
	var nb [8]byte
	binary.LittleEndian.PutUint64(nb[:], nonce)
	return nb
}

// PowDigest returns SHA-256("ab-pow-1|" || seed || nonce_le64). seed is the
// decoded (raw) 16-byte seed, not its base64url form.
func PowDigest(seed []byte, nonce uint64) [32]byte {
	nb := powNonce(nonce)
	buf := make([]byte, 0, len(PowHashDomain)+len(seed)+8)
	buf = append(buf, PowHashDomain...)
	buf = append(buf, seed...)
	buf = append(buf, nb[:]...)
	return sha256.Sum256(buf)
}

// PowCheck verifies a SHA-256 PoW: PowDigest has at least bits leading zero bits.
func PowCheck(seed []byte, nonce uint64, bits int) bool {
	d := PowDigest(seed, nonce)
	return LeadingZeroBits(d[:]) >= bits
}

// PowArgon2Digest returns argon2id(pwd = seed || nonce_le64, salt = seed, t=1, m=1024 KiB, p=1, len=32).
func PowArgon2Digest(seed []byte, nonce uint64) []byte {
	nb := powNonce(nonce)
	pwd := make([]byte, 0, len(seed)+8)
	pwd = append(pwd, seed...)
	pwd = append(pwd, nb[:]...)
	return argon2.IDKey(pwd, seed, argonTime, argonMemKiB, argonThreads, argonKeyLen)
}

// PowArgon2Check verifies an Argon2id PoW (>= bits leading zero bits).
func PowArgon2Check(seed []byte, nonce uint64, bits int) bool {
	return LeadingZeroBits(PowArgon2Digest(seed, nonce)) >= bits
}

// PowCheckAlg dispatches on alg (PowAlgSHA256 default, PowAlgArgon2id).
func PowCheckAlg(alg string, seed []byte, nonce uint64, bits int) bool {
	if alg == PowAlgArgon2id {
		return PowArgon2Check(seed, nonce, bits)
	}
	return PowCheck(seed, nonce, bits)
}

// PowBitsFor scales the difficulty with risk (architecture 16.3):
// min + round((risk - Challenge) / (Bot - Challenge) * (max - min)), clamped to [min, max].
// A degenerate threshold pair (Bot <= Challenge) yields max; NaN risk yields min.
func PowBitsFor(risk float64, th PowThresholds, minBits, maxBits int) int {
	if maxBits < minBits {
		maxBits = minBits
	}
	if math.IsNaN(risk) {
		return minBits
	}
	if th.Bot <= th.Challenge {
		return maxBits
	}
	f := (risk - th.Challenge) / (th.Bot - th.Challenge)
	f = math.Max(0, math.Min(1, f))
	b := minBits + int(math.Round(f*float64(maxBits-minBits)))
	return max(minBits, min(maxBits, b))
}

// ErrPowNonce is returned for a malformed nonce.
var ErrPowNonce = errors.New("contract: nonce must be 16 lowercase hex chars")

// ParsePowNonce parses the verify-body nonce `n`: the 8 little-endian nonce bytes as 16 hex chars.
func ParsePowNonce(n string) (uint64, error) {
	if len(n) != 16 {
		return 0, ErrPowNonce
	}
	b, err := hex.DecodeString(n)
	if err != nil {
		return 0, ErrPowNonce
	}
	return binary.LittleEndian.Uint64(b), nil
}

// FormatPowNonce is the inverse of ParsePowNonce.
func FormatPowNonce(nonce uint64) string {
	nb := powNonce(nonce)
	return hex.EncodeToString(nb[:])
}

// DecodePowSeed decodes the base64url seed of a PoW ticket into the raw bytes hashed by the PoW.
func DecodePowSeed(seed string) ([]byte, error) { return b64u.DecodeString(seed) }
