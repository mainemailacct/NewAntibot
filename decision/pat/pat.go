// Package pat implements Private Access Tokens / Privacy Pass for ANTIBOT
// (architecture 16.3): the RFC 9577 TokenChallenge encoding and the
// WWW-Authenticate challenge header, and verification of RFC 9578 token type
// 0x0002 (blind RSA, RFC 9474 RSABSSA-SHA384-PSS-Deterministic, 2048-bit).
//
// The edge route is T-036's; this package provides Verifier and the header
// builder. Verification needs only the issuers' public keys.
package pat

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// TokenTypeBlindRSA is the Privacy Pass token type 0x0002 (RFC 9578 section 8.2).
const TokenTypeBlindRSA uint16 = 0x0002

// Sizes of token type 2 (RFC 9578 section 6).
const (
	NonceSize         = 32
	DigestSize        = 32
	KeyIDSize         = 32
	AuthenticatorSize = 256 // Nk of a 2048-bit key
	TokenSize         = 2 + NonceSize + DigestSize + KeyIDSize + AuthenticatorSize
	pssSaltLen        = 48
)

// Errors.
var (
	ErrMalformed      = errors.New("pat: malformed encoding")
	ErrUnknownIssuer  = errors.New("pat: token key id does not match a configured issuer")
	ErrWrongChallenge = errors.New("pat: token is not bound to an issued challenge")
	ErrBadSignature   = errors.New("pat: token authenticator does not verify")
	ErrNoToken        = errors.New("pat: no PrivateToken in Authorization")
)

// TokenChallenge is the RFC 9577 section 2.1 structure.
type TokenChallenge struct {
	TokenType         uint16
	IssuerName        string
	RedemptionContext []byte // empty or exactly 32 bytes
	OriginInfo        string // comma-separated origin names, may be empty
}

// Marshal encodes the challenge (TLS presentation language, RFC 9577).
func (c TokenChallenge) Marshal() []byte {
	b := make([]byte, 0, 2+2+len(c.IssuerName)+1+len(c.RedemptionContext)+2+len(c.OriginInfo))
	b = binary.BigEndian.AppendUint16(b, c.TokenType)
	b = binary.BigEndian.AppendUint16(b, uint16(len(c.IssuerName)))
	b = append(b, c.IssuerName...)
	b = append(b, byte(len(c.RedemptionContext)))
	b = append(b, c.RedemptionContext...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(c.OriginInfo)))
	b = append(b, c.OriginInfo...)
	return b
}

// ParseTokenChallenge decodes a TokenChallenge.
func ParseTokenChallenge(b []byte) (TokenChallenge, error) {
	var c TokenChallenge
	if len(b) < 2+2 {
		return c, ErrMalformed
	}
	c.TokenType = binary.BigEndian.Uint16(b)
	n := int(binary.BigEndian.Uint16(b[2:]))
	b = b[4:]
	if n == 0 || len(b) < n+1 {
		return c, ErrMalformed
	}
	c.IssuerName, b = string(b[:n]), b[n:]
	n = int(b[0])
	b = b[1:]
	if (n != 0 && n != 32) || len(b) < n+2 {
		return c, ErrMalformed
	}
	c.RedemptionContext, b = append([]byte(nil), b[:n]...), b[n:]
	n = int(binary.BigEndian.Uint16(b))
	b = b[2:]
	if len(b) != n {
		return c, ErrMalformed
	}
	c.OriginInfo = string(b)
	return c, nil
}

// Digest returns SHA-256 of the encoded challenge (Token.challenge_digest).
func (c TokenChallenge) Digest() [32]byte { return sha256.Sum256(c.Marshal()) }

// RedemptionContext derives the per-ticket 32-byte redemption context the edge
// binds a challenge to (the sensor ticket id), so a token cannot be replayed on
// another ticket.
func RedemptionContext(tid string) []byte {
	h := sha256.Sum256([]byte("ab-pat-1|" + tid))
	return h[:]
}

// Issuer is a configured token issuer (AB_PAT_ISSUERS entry).
type Issuer struct {
	Name       string // operator label
	IssuerName string // TokenChallenge.issuer_name
	Key        *rsa.PublicKey
	SPKI       []byte // DER SubjectPublicKeyInfo with the RSASSA-PSS algorithm (RFC 9578 section 8.2.2)
	KeyID      [32]byte
}

// issuerJSON is one AB_PAT_ISSUERS entry.
type issuerJSON struct {
	Name       string `json:"name"`
	IssuerName string `json:"issuerName"`
	TokenKey   string `json:"tokenKey"` // base64url SPKI
}

// ParseIssuers parses the AB_PAT_ISSUERS JSON list.
func ParseIssuers(s string) ([]Issuer, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	var in []issuerJSON
	if err := json.Unmarshal([]byte(s), &in); err != nil {
		return nil, fmt.Errorf("pat: AB_PAT_ISSUERS: %w", err)
	}
	out := make([]Issuer, 0, len(in))
	for _, e := range in {
		spki, err := decodeB64(e.TokenKey)
		if err != nil || e.IssuerName == "" {
			return nil, fmt.Errorf("pat: issuer %q: bad tokenKey or issuerName", e.Name)
		}
		iss, err := NewIssuer(e.Name, e.IssuerName, spki)
		if err != nil {
			return nil, fmt.Errorf("pat: issuer %q: %w", e.Name, err)
		}
		out = append(out, iss)
	}
	return out, nil
}

// spki is SubjectPublicKeyInfo with the algorithm kept raw (x509 does not parse RSASSA-PSS SPKIs).
type spki struct {
	Alg asn1.RawValue
	Key asn1.BitString
}

// NewIssuer builds an Issuer from a DER SPKI. The algorithm must be RSASSA-PSS
// (1.2.840.113549.1.1.10) or rsaEncryption and the key a 2048-bit RSA key.
func NewIssuer(name, issuerName string, der []byte) (Issuer, error) {
	var s spki
	if rest, err := asn1.Unmarshal(der, &s); err != nil || len(rest) != 0 {
		return Issuer{}, ErrMalformed
	}
	pub, err := x509.ParsePKCS1PublicKey(s.Key.RightAlign())
	if err != nil {
		return Issuer{}, ErrMalformed
	}
	if pub.N.BitLen() != 2048 {
		return Issuer{}, errors.New("pat: token type 2 needs a 2048-bit key")
	}
	return Issuer{Name: name, IssuerName: issuerName, Key: pub, SPKI: append([]byte(nil), der...), KeyID: sha256.Sum256(der)}, nil
}

// MarshalSPKI encodes pub as the RFC 9578 section 8.2.2 SubjectPublicKeyInfo
// (RSASSA-PSS with SHA-384, MGF1-SHA-384, salt length 48).
func MarshalSPKI(pub *rsa.PublicKey) ([]byte, error) {
	return asn1.Marshal(spki{
		Alg: asn1.RawValue{FullBytes: pssAlgID},
		Key: asn1.BitString{Bytes: x509.MarshalPKCS1PublicKey(pub), BitLength: 8 * len(x509.MarshalPKCS1PublicKey(pub))},
	})
}

// pssAlgID is the DER AlgorithmIdentifier of RFC 9578 section 8.2.2.
var pssAlgID = mustHex("303d06092a864886f70d01010a3030a00d300b0609608648016503040202a11a301806092a864886f70d010108300b0609608648016503040202a203020130")

func mustHex(s string) []byte {
	b := make([]byte, len(s)/2)
	for i := range b {
		v, err := strconv.ParseUint(s[2*i:2*i+2], 16, 8)
		if err != nil {
			panic(err)
		}
		b[i] = byte(v)
	}
	return b
}

// Challenge builds the issuer's TokenChallenge for a redemption context and origin.
func (i Issuer) Challenge(redemptionContext []byte, originInfo string) TokenChallenge {
	return TokenChallenge{TokenType: TokenTypeBlindRSA, IssuerName: i.IssuerName, RedemptionContext: redemptionContext, OriginInfo: originInfo}
}

// WWWAuthenticate returns the RFC 9577 section 2.1 challenge header value for
// issuer i: `PrivateToken challenge="...", token-key="...", max-age=N`.
// maxAge <= 0 omits max-age. Send one header per issuer.
func WWWAuthenticate(c TokenChallenge, tokenKeySPKI []byte, maxAge int) string {
	var b strings.Builder
	b.WriteString(`PrivateToken challenge="`)
	b.WriteString(base64.RawURLEncoding.EncodeToString(c.Marshal()))
	b.WriteByte('"')
	if len(tokenKeySPKI) > 0 {
		b.WriteString(`, token-key="`)
		b.WriteString(base64.RawURLEncoding.EncodeToString(tokenKeySPKI))
		b.WriteByte('"')
	}
	if maxAge > 0 {
		b.WriteString(", max-age=" + strconv.Itoa(maxAge))
	}
	return b.String()
}

// Token is the RFC 9578 section 6 token (type 2).
type Token struct {
	TokenType       uint16
	Nonce           [NonceSize]byte
	ChallengeDigest [DigestSize]byte
	TokenKeyID      [KeyIDSize]byte
	Authenticator   []byte
}

// ParseToken decodes a type 2 token.
func ParseToken(b []byte) (Token, error) {
	var t Token
	if len(b) != TokenSize {
		return t, ErrMalformed
	}
	t.TokenType = binary.BigEndian.Uint16(b)
	if t.TokenType != TokenTypeBlindRSA {
		return t, ErrMalformed
	}
	copy(t.Nonce[:], b[2:])
	copy(t.ChallengeDigest[:], b[34:])
	copy(t.TokenKeyID[:], b[66:])
	t.Authenticator = append([]byte(nil), b[98:]...)
	return t, nil
}

// AuthenticatorInput returns token_type || nonce || challenge_digest || token_key_id.
func (t Token) AuthenticatorInput() []byte {
	b := make([]byte, 0, 98)
	b = binary.BigEndian.AppendUint16(b, t.TokenType)
	b = append(b, t.Nonce[:]...)
	b = append(b, t.ChallengeDigest[:]...)
	b = append(b, t.TokenKeyID[:]...)
	return b
}

// Marshal encodes the token.
func (t Token) Marshal() []byte { return append(t.AuthenticatorInput(), t.Authenticator...) }

// VerifyPSS verifies an RFC 9474 RSABSSA-SHA384-PSS-Deterministic signature
// (RSASSA-PSS, SHA-384, MGF1-SHA-384, 48-byte salt) over msg.
func VerifyPSS(pub *rsa.PublicKey, msg, sig []byte) error {
	h := sha512.Sum384(msg)
	if err := rsa.VerifyPSS(pub, crypto.SHA384, h[:], sig, &rsa.PSSOptions{SaltLength: pssSaltLen}); err != nil {
		return ErrBadSignature
	}
	return nil
}

// Verifier checks tokens against configured issuers.
type Verifier struct{ issuers []Issuer }

// NewVerifier returns a Verifier for issuers.
func NewVerifier(issuers []Issuer) *Verifier { return &Verifier{issuers: issuers} }

// Issuers returns the configured issuers.
func (v *Verifier) Issuers() []Issuer { return v.issuers }

// Result describes a verified token.
type Result struct {
	Issuer Issuer
	Token  Token
}

// Verify checks a type 2 token: its key id selects the issuer, its challenge
// digest must equal the digest of one of the challenges the edge issued for
// this request (want), and the authenticator must verify. Token replay is the
// caller's concern (the edge binds each challenge to one ticket through the
// redemption context and consumes the ticket).
func (v *Verifier) Verify(token []byte, want []TokenChallenge) (Result, error) {
	t, err := ParseToken(token)
	if err != nil {
		return Result{}, err
	}
	var iss *Issuer
	for i := range v.issuers {
		if v.issuers[i].KeyID == t.TokenKeyID {
			iss = &v.issuers[i]
			break
		}
	}
	if iss == nil {
		return Result{}, ErrUnknownIssuer
	}
	bound := false
	for _, c := range want {
		if c.TokenType == TokenTypeBlindRSA && c.IssuerName == iss.IssuerName && bytes.Equal(c.digestBytes(), t.ChallengeDigest[:]) {
			bound = true
			break
		}
	}
	if !bound {
		return Result{}, ErrWrongChallenge
	}
	if err := VerifyPSS(iss.Key, t.AuthenticatorInput(), t.Authenticator); err != nil {
		return Result{}, err
	}
	return Result{Issuer: *iss, Token: t}, nil
}

func (c TokenChallenge) digestBytes() []byte { d := c.Digest(); return d[:] }

// VerifyAuthorization parses an Authorization header value
// (`PrivateToken token="<b64url>"`, several tokens may be comma-separated) and
// returns the first token that verifies.
func (v *Verifier) VerifyAuthorization(authorization string, want []TokenChallenge) (Result, error) {
	toks := ParseAuthorization(authorization)
	if len(toks) == 0 {
		return Result{}, ErrNoToken
	}
	var last error = ErrNoToken
	for _, t := range toks {
		r, err := v.Verify(t, want)
		if err == nil {
			return r, nil
		}
		last = err
	}
	return Result{}, last
}

// ParseAuthorization extracts the decoded token bytes of every
// `PrivateToken token="..."` credential in an Authorization header value.
func ParseAuthorization(h string) [][]byte {
	var out [][]byte
	rest := h
	for {
		i := strings.Index(strings.ToLower(rest), "privatetoken")
		if i < 0 {
			return out
		}
		rest = rest[i+len("privatetoken"):]
		j := strings.Index(rest, "token=")
		if j < 0 {
			return out
		}
		rest = rest[j+len("token="):]
		val := rest
		if strings.HasPrefix(val, `"`) {
			end := strings.IndexByte(val[1:], '"')
			if end < 0 {
				return out
			}
			val = val[1 : 1+end]
		} else if k := strings.IndexAny(val, ", "); k >= 0 {
			val = val[:k]
		}
		if b, err := decodeB64(val); err == nil {
			out = append(out, b)
		}
	}
}

func decodeB64(s string) ([]byte, error) {
	s = strings.TrimRight(s, "=")
	return base64.RawURLEncoding.DecodeString(s)
}
