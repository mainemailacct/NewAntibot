package contract

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/sha256"
	"errors"
	"math/big"

	"antibot/decision/signal"
)

// KidLen is the length of a device-key id (characters of b64url).
const KidLen = 22

// ErrBadJWK is returned for a JWK that is not a valid EC P-256 public key.
var ErrBadJWK = errors.New("contract: invalid P-256 JWK")

// ThumbprintInput returns the RFC 7638 thumbprint input of a public EC JWK:
// {"crv":"P-256","kty":"EC","x":"..","y":".."} (members in lexicographic order, no whitespace).
func ThumbprintInput(jwk signal.JWK) string {
	return `{"crv":"` + jwk.Crv + `","kty":"` + jwk.Kty + `","x":"` + jwk.X + `","y":"` + jwk.Y + `"}`
}

// KeyThumbprint returns the RFC 7638 thumbprint: b64url(SHA-256(ThumbprintInput)).
func KeyThumbprint(jwk signal.JWK) string {
	h := sha256.Sum256([]byte(ThumbprintInput(jwk)))
	return b64u.EncodeToString(h[:])
}

// Kid returns the key id: the first 22 characters of the thumbprint.
func Kid(jwk signal.JWK) string { return KeyThumbprint(jwk)[:KidLen] }

func publicKey(jwk signal.JWK) (*ecdsa.PublicKey, error) {
	if jwk.Kty != "EC" || jwk.Crv != "P-256" {
		return nil, ErrBadJWK
	}
	x, err1 := b64u.DecodeString(jwk.X)
	y, err2 := b64u.DecodeString(jwk.Y)
	if err1 != nil || err2 != nil || len(x) != 32 || len(y) != 32 {
		return nil, ErrBadJWK
	}
	pt := append([]byte{4}, append(x, y...)...)
	if _, err := ecdh.P256().NewPublicKey(pt); err != nil { // validates the point is on the curve
		return nil, ErrBadJWK
	}
	pub := &ecdsa.PublicKey{Curve: ecdsaP256()}
	pub.X, pub.Y = new(big.Int).SetBytes(x), new(big.Int).SetBytes(y)
	return pub, nil
}

// VerifyKeySignature verifies sigB64u (ECDSA P-256, SHA-256, P1363 r||s) over
// "ab-key-1|" + tid with the public key jwk.
func VerifyKeySignature(jwk signal.JWK, tid, sigB64u string) bool {
	pub, err := publicKey(jwk)
	if err != nil {
		return false
	}
	sig, err := b64u.DecodeString(sigB64u)
	if err != nil || len(sig) != 64 {
		return false
	}
	h := sha256.Sum256([]byte(KeySigDomain + tid))
	return ecdsa.Verify(pub, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
}

// KeyStatus checks a payload key proof and returns signal.KeyOK, KeyInvalid
// (thumbprint != kid, malformed JWK or bad signature) or KeyAbsent (nil/empty).
func KeyStatus(k *signal.DeviceKey, tid string) string {
	if k == nil || (k.Kid == "" && k.JWK == nil && k.Sig == "") {
		return signal.KeyAbsent
	}
	if k.JWK == nil || k.Kid == "" || Kid(*k.JWK) != k.Kid || !VerifyKeySignature(*k.JWK, tid, k.Sig) {
		return signal.KeyInvalid
	}
	return signal.KeyOK
}
