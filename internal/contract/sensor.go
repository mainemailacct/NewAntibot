package contract

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Sensor-related constants (architecture 15.4).
const (
	// SensorPagePrefix is the reserved route prefix of the sensor endpoints.
	SensorPagePrefix = "/__ab/s/"
	// SensorCollectPath receives the envelope POST.
	SensorCollectPath = "/__ab/s/collect"
	// SensorPingPath answers 204 for the RTT probe.
	SensorPingPath = "/__ab/s/ping"
	// SensorNoJSPath is the <noscript> fallback (?t=<ticket>[&e=1]).
	SensorNoJSPath = "/__ab/s/nojs"
	// SensorBootID is the id of the JSON data block carrying SensorBootstrap.
	SensorBootID = "ab-boot"
	// SensorCSPTemplate is the sensor page CSP; replace NonceToken with the per-response nonce.
	SensorCSPTemplate = "default-src 'none'; script-src 'nonce-{N}' 'wasm-unsafe-eval'; connect-src 'self'; frame-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
	// NonceToken is the placeholder in SensorCSPTemplate.
	NonceToken = "{N}"
	// SensorReferrerPolicy is the page Referrer-Policy.
	SensorReferrerPolicy = "no-referrer"

	// TicketTTL is the lifetime of a sensor ticket.
	TicketTTL = 60 * time.Second
	// SnapshotTTL is the TTL of ab:sensor:t:{tid}.
	SnapshotTTL = 90 * time.Second
	// SensorJSTTL is the TTL of ab:sensor:js:{deviceId}.
	SensorJSTTL = 120 * time.Second
	// ClearanceTTL is the clearance cookie lifetime.
	ClearanceTTL = 30 * time.Minute
	// MaxEnvelopeBytes / MaxPayloadBytes bound the POST body and decoded payload.
	MaxEnvelopeBytes = 32 * 1024
	MaxPayloadBytes  = 24 * 1024

	ticketMAC = "ab-sensor-t1|"
	keyLabel  = "ab-sensor-k1|"

	// Device history TTLs (architecture 15.5).
	DeviceHashTTL    = 30 * 24 * time.Hour
	DeviceIPsTTL     = 24 * time.Hour
	DeviceByIPTTL    = time.Hour
	DeviceFlaggedTTL = 30 * 24 * time.Hour
)

// SensorCSP returns SensorCSPTemplate with nonce substituted.
func SensorCSP(nonce string) string { return strings.Replace(SensorCSPTemplate, NonceToken, nonce, 1) }

// Redis keys (architecture 15.4, 15.5).

// SensorSnapshotKey returns ab:sensor:t:{tid}.
func SensorSnapshotKey(tid string) string { return "ab:sensor:t:" + tid }

// SensorJSKey returns ab:sensor:js:{deviceId}.
func SensorJSKey(deviceID string) string { return "ab:sensor:js:" + deviceID }

// DeviceKey returns ab:dh:{dh} (HASH first,last,n,human,bot).
func DeviceKey(dh string) string { return "ab:dh:" + dh }

// DeviceIPsKey returns ab:dh:ips:{dh} (HyperLogLog of ipHashes).
func DeviceIPsKey(dh string) string { return "ab:dh:ips:" + dh }

// DeviceByIPKey returns ab:dh:byip:{ipHash} (HyperLogLog of device hashes).
func DeviceByIPKey(ipHash string) string { return "ab:dh:byip:" + ipHash }

// DeviceFlaggedKey returns ab:dh:flagged:{dh}.
func DeviceFlaggedKey(dh string) string { return "ab:dh:flagged:" + dh }

// SensorBootstrap is the JSON data block passed to the sensor page.
type SensorBootstrap struct {
	T string  `json:"t"` // ticket
	K string  `json:"k"` // standard-base64 AES key
	S *string `json:"s"` // "stun:host:port" or null
}

// SensorEnvelope is the POST /__ab/s/collect body. Encrypted form: IV+CT.
// Unencrypted form (no WebCrypto): Enc == "none" and P holds the payload.
type SensorEnvelope struct {
	V   int             `json:"v"`
	T   string          `json:"t"`
	IV  string          `json:"iv,omitempty"`  // standard base64, 12 bytes
	CT  string          `json:"ct,omitempty"`  // standard base64, ciphertext||tag
	Enc string          `json:"enc,omitempty"` // "none" for the plaintext form
	P   json.RawMessage `json:"p,omitempty"`
}

// Ticket is the JSON part of a sensor ticket.
type Ticket struct {
	TID string `json:"tid"`           // 16 random bytes, base64url
	RID string `json:"rid"`           // request id
	LID string `json:"lid"`           // link id
	IPH string `json:"iph"`           // ipHash at issue time
	Exp int64  `json:"exp"`           // unix seconds
	Var *int   `json:"var,omitempty"` // polymorphic sensor variant id (M3, architecture 16.3)
}

// Ticket errors.
var (
	ErrTicketFormat    = errors.New("contract: malformed ticket")
	ErrTicketSignature = errors.New("contract: bad ticket signature")
	ErrTicketExpired   = errors.New("contract: ticket expired")
)

var b64u = base64.RawURLEncoding

func hmacSum(key []byte, msg string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}

// SignTicket returns base64url(json) + "." + base64url(HMAC-SHA256(tokenKey, "ab-sensor-t1|" + json)).
func SignTicket(tokenKey []byte, t Ticket) (string, error) {
	j, err := json.Marshal(t)
	if err != nil {
		return "", err
	}
	return SignTicketJSON(tokenKey, j), nil
}

// SignTicketJSON signs an already serialised ticket JSON.
func SignTicketJSON(tokenKey, j []byte) string {
	return b64u.EncodeToString(j) + "." + b64u.EncodeToString(hmacSum(tokenKey, ticketMAC+string(j)))
}

// VerifyTicket checks the signature and expiry (now) and returns the ticket.
func VerifyTicket(tokenKey []byte, ticket string, now time.Time) (Ticket, error) {
	var t Ticket
	p, s, ok := strings.Cut(ticket, ".")
	if !ok {
		return t, ErrTicketFormat
	}
	j, err := b64u.DecodeString(p)
	if err != nil {
		return t, ErrTicketFormat
	}
	sig, err := b64u.DecodeString(s)
	if err != nil {
		return t, ErrTicketFormat
	}
	if !hmac.Equal(sig, hmacSum(tokenKey, ticketMAC+string(j))) {
		return t, ErrTicketSignature
	}
	if err := json.Unmarshal(j, &t); err != nil || t.TID == "" {
		return Ticket{}, ErrTicketFormat
	}
	if now.Unix() >= t.Exp {
		return t, ErrTicketExpired
	}
	return t, nil
}

// DeriveSensorKey returns the 32-byte AES-256-GCM key HMAC-SHA256(tokenKey, "ab-sensor-k1|" + tid).
func DeriveSensorKey(tokenKey []byte, tid string) []byte { return hmacSum(tokenKey, keyLabel+tid) }

// OpenEnvelope decrypts an encrypted envelope (AES-256-GCM, AAD = tid) and returns the plaintext.
func OpenEnvelope(key []byte, tid string, env SensorEnvelope) ([]byte, error) {
	iv, err := base64.StdEncoding.DecodeString(env.IV)
	if err != nil {
		return nil, err
	}
	ct, err := base64.StdEncoding.DecodeString(env.CT)
	if err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	if len(iv) != g.NonceSize() {
		return nil, errors.New("contract: bad iv length")
	}
	return g.Open(nil, iv, ct, []byte(tid))
}

// SealEnvelope encrypts plaintext (test/tooling helper; the browser does this in production).
func SealEnvelope(key []byte, tid string, iv, plaintext []byte) (SensorEnvelope, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return SensorEnvelope{}, err
	}
	g, err := cipher.NewGCM(blk)
	if err != nil {
		return SensorEnvelope{}, err
	}
	ct := g.Seal(nil, iv, plaintext, []byte(tid))
	return SensorEnvelope{V: 1, IV: base64.StdEncoding.EncodeToString(iv), CT: base64.StdEncoding.EncodeToString(ct)}, nil
}

// SnapshotSignal is a phase-1 signal as stored in the snapshot.
type SnapshotSignal struct {
	ID       string            `json:"id"`
	Layer    uint8             `json:"layer"`
	Score    float64           `json:"score"`
	Conf     float64           `json:"conf"`
	Veto     uint8             `json:"veto,omitempty"` // 0 none, 1 allow, 2 bot
	Category string            `json:"category,omitempty"`
	Detail   string            `json:"detail,omitempty"`
	Evidence map[string]string `json:"evidence,omitempty"`
}

// SnapshotDevice mirrors signal.DeviceInfo.
type SnapshotDevice struct {
	Type           string `json:"type,omitempty"`
	OS             string `json:"os,omitempty"`
	OSVersion      string `json:"osVersion,omitempty"`
	Browser        string `json:"browser,omitempty"`
	BrowserVersion string `json:"browserVersion,omitempty"`
	BrowserMajor   int    `json:"browserMajor,omitempty"`
	InApp          string `json:"inApp,omitempty"`
}

// SnapshotEnrich is the enrichment subset kept in the snapshot.
type SnapshotEnrich struct {
	Country   string         `json:"country,omitempty"`
	Region    string         `json:"region,omitempty"`
	Timezone  string         `json:"timezone,omitempty"`
	ASN       uint32         `json:"asn,omitempty"`
	ASNClass  string         `json:"asnClass,omitempty"`
	IsPrivate bool           `json:"isPrivate,omitempty"`
	Device    SnapshotDevice `json:"device"`
}

// SensorSnapshot is the JSON at ab:sensor:t:{tid} (TTL 90 s, GETDEL single use).
type SensorSnapshot struct {
	RID            string             `json:"rid"`
	LinkID         string             `json:"linkId"`
	OrgID          string             `json:"orgId"`
	Host           string             `json:"host"`
	Slug           string             `json:"slug"`
	RawQuery       string             `json:"rawQuery"`
	UA             string             `json:"ua"`
	AcceptLanguage string             `json:"acceptLanguage"`
	CHHeaders      map[string]string  `json:"chHeaders,omitempty"`
	Enrich         SnapshotEnrich     `json:"enrich"`
	Attrs          map[string]string  `json:"attrs,omitempty"` // device_id, ja4, ja3, h2_fp, header_fp
	Prior          []SnapshotSignal   `json:"prior"`
	Features       map[string]float64 `json:"features,omitempty"` // phase-1 feature vector (zero-point and disabled signals are not in Prior)
	Risk1          float64            `json:"risk1"`
	LogOdds1       float64            `json:"logOdds1"`
	TS             time.Time          `json:"ts"`
}

// ClearancePayload is the clearance v2 cookie payload (architecture 15.6).
type ClearancePayload struct {
	IPH string `json:"iph"`
	DID string `json:"did"` // __ab_id value
	DH  string `json:"dh"`  // device hash or ""
	Exp int64  `json:"exp"` // unix seconds
}

// Sensor modes.
const (
	SensorAuto     = "auto"
	SensorAlways   = "always"
	SensorAdaptive = "adaptive"
	SensorOff      = "off"
)

// ResolveSensorMode resolves the effective sensor mode (architecture 15.7).
// challengeType "none" forces off; sensor "" or "auto" (or unknown) resolves by
// protection mode: strict and balanced (and unknown modes) -> always,
// permissive -> adaptive. Explicit always/adaptive/off win otherwise.
// The result is one of SensorAlways, SensorAdaptive, SensorOff.
func ResolveSensorMode(mode, sensor, challengeType string) string {
	if challengeType == "none" {
		return SensorOff
	}
	switch sensor {
	case SensorAlways, SensorAdaptive, SensorOff:
		return sensor
	}
	if mode == "permissive" {
		return SensorAdaptive
	}
	return SensorAlways
}
