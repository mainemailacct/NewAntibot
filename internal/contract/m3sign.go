package contract

import (
	"crypto/hmac"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// PowTicket is the JSON part of a PoW ticket (architecture 16.3).
type PowTicket struct {
	CID  string `json:"cid"`  // 16 random bytes, base64url
	RID  string `json:"rid"`  // request id
	LID  string `json:"lid"`  // link id
	IPH  string `json:"iph"`  // ipHash at issue time
	Exp  int64  `json:"exp"`  // unix seconds (issue + 120 s)
	Alg  string `json:"alg"`  // sha256|argon2id
	Bits int    `json:"bits"` // required leading zero bits
	Seed string `json:"seed"` // 16 random bytes, base64url
}

// SignPowTicket returns base64url(json) + "." + base64url(HMAC-SHA256(tokenKey, "ab-pow-t1|" + json)).
func SignPowTicket(tokenKey []byte, t PowTicket) (string, error) {
	j, err := json.Marshal(t)
	if err != nil {
		return "", err
	}
	return signToken(tokenKey, powTicketMAC, j), nil
}

// VerifyPowTicket checks signature and expiry (now).
func VerifyPowTicket(tokenKey []byte, ticket string, now time.Time) (PowTicket, error) {
	var t PowTicket
	j, err := openToken(tokenKey, powTicketMAC, ticket)
	if err != nil {
		return t, err
	}
	if err := json.Unmarshal(j, &t); err != nil || t.CID == "" || t.Seed == "" {
		return PowTicket{}, ErrTicketFormat
	}
	if now.Unix() >= t.Exp {
		return t, ErrTicketExpired
	}
	return t, nil
}

// PowSnapshot is the JSON at ab:pow:{cid}: the sensor snapshot fields plus the
// challenge state. SensorSnapshot.Prior holds the signals replayed into the
// challenge phase (sensor-phase signals, or request-phase signals when From is "request").
type PowSnapshot struct {
	SensorSnapshot
	Risk2    float64 `json:"risk2"`
	LogOdds2 float64 `json:"logOdds2"`
	IssuedMs int64   `json:"issuedMs"`
	From     string  `json:"from"` // request|sensor
}

// PowSnapshot.From values.
const (
	PowFromRequest = "request"
	PowFromSensor  = "sensor"
)

// HoneypotToken is the JSON part of a honeypot token.
type HoneypotToken struct {
	RID string `json:"rid"`
	IPH string `json:"iph"`
	TS  int64  `json:"ts"` // unix seconds
}

// SignHoneypotToken returns b64url(json) + "." + b64url(HMAC-SHA256(tokenKey, "ab-hp-1|" + json))[:16].
func SignHoneypotToken(tokenKey []byte, h HoneypotToken) (string, error) {
	j, err := json.Marshal(h)
	if err != nil {
		return "", err
	}
	return b64u.EncodeToString(j) + "." + b64u.EncodeToString(hmacSum(tokenKey, hpMAC+string(j)))[:16], nil
}

// VerifyHoneypotToken checks the truncated MAC. It does not check age: the caller
// decides (HoneypotTokenMaxAge); the hit is recorded either way.
func VerifyHoneypotToken(tokenKey []byte, token string) (HoneypotToken, error) {
	var h HoneypotToken
	p, mac, ok := strings.Cut(token, ".")
	if !ok {
		return h, ErrTicketFormat
	}
	j, err := b64u.DecodeString(p)
	if err != nil {
		return h, ErrTicketFormat
	}
	want := b64u.EncodeToString(hmacSum(tokenKey, hpMAC+string(j)))[:16]
	if !hmac.Equal([]byte(mac), []byte(want)) {
		return h, ErrTicketSignature
	}
	if err := json.Unmarshal(j, &h); err != nil {
		return HoneypotToken{}, ErrTicketFormat
	}
	return h, nil
}

// CIDRecord is the JSON at ab:cid:{rid} (TTL 7 d).
type CIDRecord struct {
	LID      string `json:"lid"`
	Org      string `json:"org"`
	DH       string `json:"dh"`  // device hash or ""
	KID      string `json:"kid"` // device key id or ""
	DID      string `json:"did"` // __ab_id value
	IPH      string `json:"iph"`
	DestHost string `json:"destHost"`
	TS       int64  `json:"ts"` // unix ms
}

// ErrCIDFormat is returned for a malformed or forged click id.
var ErrCIDFormat = errors.New("contract: malformed click id")

// SignCID returns b64url(rid) + "." + b64url(HMAC-SHA256(tokenKey, "ab-cid-1|" + rid))[:16].
func SignCID(tokenKey []byte, rid string) string {
	return b64u.EncodeToString([]byte(rid)) + "." + b64u.EncodeToString(hmacSum(tokenKey, cidMAC+rid))[:16]
}

// VerifyCID returns the request id of a valid click id.
func VerifyCID(tokenKey []byte, cid string) (string, error) {
	p, mac, ok := strings.Cut(cid, ".")
	if !ok || p == "" {
		return "", ErrCIDFormat
	}
	b, err := b64u.DecodeString(p)
	if err != nil {
		return "", ErrCIDFormat
	}
	rid := string(b)
	want := b64u.EncodeToString(hmacSum(tokenKey, cidMAC+rid))[:16]
	if !hmac.Equal([]byte(mac), []byte(want)) {
		return "", ErrCIDFormat
	}
	return rid, nil
}

// signToken builds b64url(json) "." b64url(HMAC(key, domain+json)).
func signToken(key []byte, domain string, j []byte) string {
	return b64u.EncodeToString(j) + "." + b64u.EncodeToString(hmacSum(key, domain+string(j)))
}

// openToken verifies the signature of a ticket-format token and returns its JSON.
func openToken(key []byte, domain, token string) ([]byte, error) {
	p, s, ok := strings.Cut(token, ".")
	if !ok {
		return nil, ErrTicketFormat
	}
	j, err := b64u.DecodeString(p)
	if err != nil {
		return nil, ErrTicketFormat
	}
	sig, err := b64u.DecodeString(s)
	if err != nil {
		return nil, ErrTicketFormat
	}
	if !hmac.Equal(sig, hmacSum(key, domain+string(j))) {
		return nil, ErrTicketSignature
	}
	return j, nil
}
