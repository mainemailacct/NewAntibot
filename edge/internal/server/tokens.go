package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"

	"antibot/internal/contract"
)

// Cookie names and token constants.
const (
	deviceCookie    = "__ab_id"
	clearanceCookie = "__ab_clr"

	challengeTTL  = 60 * time.Second
	clearanceTTL  = 30 * time.Minute
	deviceCookieS = 365 * 24 * 3600
)

var b64 = base64.RawURLEncoding

// signer produces and verifies HMAC-SHA256 signed tokens "base64url(payload).base64url(mac)".
// Each token kind uses a distinct domain-separation prefix so that a token of
// one kind can never validate as another.
type signer struct{ key, prev []byte } // prev: previous key accepted for verification during a rotation window

func (s signer) mac(domain string, payload []byte) []byte { return macWith(s.key, domain, payload) }

func macWith(key []byte, domain string, payload []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(domain))
	m.Write([]byte{0})
	m.Write(payload)
	return m.Sum(nil)
}

func (s signer) sign(domain string, payload []byte) string {
	return b64.EncodeToString(payload) + "." + b64.EncodeToString(s.mac(domain, payload))
}

// open verifies tok and returns the payload.
func (s signer) open(domain, tok string) ([]byte, bool) {
	i := strings.IndexByte(tok, '.')
	if i <= 0 || i == len(tok)-1 || len(tok) > 2048 {
		return nil, false
	}
	payload, err := b64.DecodeString(tok[:i])
	if err != nil {
		return nil, false
	}
	got, err := b64.DecodeString(tok[i+1:])
	if err != nil {
		return nil, false
	}
	if !hmac.Equal(got, s.mac(domain, payload)) && (len(s.prev) == 0 || !hmac.Equal(got, macWith(s.prev, domain, payload))) {
		return nil, false
	}
	return payload, true
}

// newDeviceID mints a signed random device ID: base64url(16 random bytes) + "." + mac.
func (s signer) newDeviceID() string {
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	return s.sign("dev", raw[:])
}

// validDeviceID reports whether v is a correctly signed device ID.
func (s signer) validDeviceID(v string) bool {
	p, ok := s.open("dev", v)
	return ok && len(p) == 16
}

// challengeToken is the payload of the interstitial token.
type challengeToken struct {
	V   int    `json:"v"`
	RID string `json:"rid"`
	LID string `json:"lid"`
	IPH string `json:"iph"`
	Exp int64  `json:"exp"`
	N   string `json:"n"`
}

func (s signer) newChallenge(rid, lid, iph string, now time.Time) (tok string, nonce string) {
	var n [12]byte
	_, _ = rand.Read(n[:])
	nonce = b64.EncodeToString(n[:])
	p, _ := json.Marshal(challengeToken{V: 1, RID: rid, LID: lid, IPH: iph, Exp: now.Add(challengeTTL).Unix(), N: nonce})
	return s.sign("chal", p), nonce
}

// openChallenge verifies signature and expiry (not IP binding or replay).
func (s signer) openChallenge(tok string, now time.Time) (*challengeToken, bool) {
	p, ok := s.open("chal", tok)
	if !ok {
		return nil, false
	}
	var ct challengeToken
	if err := json.Unmarshal(p, &ct); err != nil || ct.V != 1 || ct.N == "" || now.Unix() > ct.Exp {
		return nil, false
	}
	return &ct, true
}

// newClearance issues a clearance v2 token (architecture 15.6): payload
// {iph, did, dh, exp}, bound to the ipHash and the __ab_id device cookie.
func (s signer) newClearance(iph, did, dh string, now time.Time) string {
	p, _ := json.Marshal(contract.ClearancePayload{IPH: iph, DID: did, DH: dh, Exp: now.Add(clearanceTTL).Unix()})
	return s.sign("clr2", p)
}

// checkClearance returns "valid" when v is a good, unexpired v2 clearance bound
// to iph and the request's device cookie did, else "invalid". M1-format
// cookies (different domain, no did) are invalid.
func (s signer) checkClearance(v, iph, did string, now time.Time) string {
	p, ok := s.open("clr2", v)
	if !ok {
		return "invalid"
	}
	var c contract.ClearancePayload
	if json.Unmarshal(p, &c) != nil || c.DID == "" || now.Unix() > c.Exp ||
		!hmac.Equal([]byte(c.IPH), []byte(iph)) || !hmac.Equal([]byte(c.DID), []byte(did)) {
		return "invalid"
	}
	return "valid"
}
