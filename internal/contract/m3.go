package contract

import (
	"strings"
	"time"
)

// Milestone 3 contract constants (architecture 16).
const (
	// ConversionSubject / LoginSubject are the NATS subjects of conversion and login-risk events.
	ConversionSubject = "ab.events.conversion.v1"
	LoginSubject      = "ab.events.login.v1"
	// DefaultClickIDParam is the default Tracking.ClickIDParam.
	DefaultClickIDParam = "ab_cid"

	// Edge routes (16.3, 16.6).
	ChallengePrefix     = "/__ab/c/"
	PowPagePath         = "/__ab/c/p"
	PowVerifyPath       = "/__ab/c/verify"
	PuzzlePagePath      = "/__ab/c/z"
	PuzzleImagePath     = "/__ab/c/z.png"
	PuzzleVerifyPath    = "/__ab/c/puzzle"
	HoneypotPrefix      = "/__ab/hp/"
	DecoyPrefix         = "/__ab/d/"
	BeaconScriptPath    = "/__ab/b.js"
	BeaconCollectPath   = "/__ab/b/collect"
	ConversionPixelPath = "/__ab/px"
	PATPath             = "/__ab/s/pat"

	// ChallengeCSPTemplate is the PoW/puzzle page CSP; replace NonceToken with the nonce.
	ChallengeCSPTemplate = "default-src 'none'; script-src 'nonce-{N}'; worker-src 'self'; connect-src 'self'; img-src 'self'; style-src 'nonce-{N}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
	// ChallengeWorkerCSP is carried by the worker script response.
	ChallengeWorkerCSP = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'"

	// Domain separators of the signed tokens.
	powTicketMAC = "ab-pow-t1|"
	cidMAC       = "ab-cid-1|"
	hpMAC        = "ab-hp-1|"
	// PowHashDomain prefixes the SHA-256 PoW input.
	PowHashDomain = "ab-pow-1|"
	// KeySigDomain prefixes the tid signed by the device key.
	KeySigDomain = "ab-key-1|"

	// TTLs and limits.
	PowTicketTTL        = 120 * time.Second
	PowSnapshotTTL      = 120 * time.Second
	PowVerifyMaxBytes   = 16 * 1024
	BeaconMaxBytes      = 8 * 1024
	MaxSensorPayload3   = 32 * 1024 // decoded sensor payload limit from M3 (l6, key, vm)
	KeyHistTTL          = 90 * 24 * time.Hour
	KeyHistDevicesTTL   = 24 * time.Hour
	PATTTL              = 90 * time.Second
	NavTTL              = 10 * time.Minute
	NavMaxEntries       = 200
	FlagTTL             = 24 * time.Hour
	CIDTTL              = 7 * 24 * time.Hour
	CIDSeenTTL          = 7 * 24 * time.Hour
	SprayTTL            = time.Hour
	HoneypotTokenMaxAge = 24 * time.Hour
)

// Challenge types (LinkConfig.Protection.ChallengeType).
const (
	ChallengeNone        = "none"
	ChallengeInvisible   = "invisible"
	ChallengePow         = "pow"
	ChallengeInteractive = "interactive"
	ChallengeCaptcha     = "captcha" // architecture 18.2: resolved like "pow"; the edge swaps in the org's provider page
)

// PoW algorithms.
const (
	PowAlgSHA256   = "sha256"
	PowAlgArgon2id = "argon2id"
)

// Ladder steps (ChallengeLadder fields).
const (
	StepAllow     = "allow"     // no challenge; fail-open
	StepInvisible = "invisible" // M1 invisible token page
	StepPow       = "pow"       // PoW page
	StepPuzzle    = "puzzle"    // interactive puzzle
)

// ChallengeLadder is the resolved escalation ladder of a link (architecture 16.1).
type ChallengeLadder struct {
	// Request is what a request-phase CHALLENGE does when the sensor is off or unavailable:
	// StepInvisible or StepPow.
	Request string `json:"request"`
	// Sensor is what a sensor-phase CHALLENGE does: StepAllow (M2 fail-open) or StepPow.
	Sensor string `json:"sensor"`
	// Challenge is what a still-ambiguous challenge-phase result does: StepAllow or StepPuzzle.
	Challenge string `json:"challenge"`
}

// ResolveChallengeLadder resolves the escalation ladder from the protection mode,
// the link's challengeType and the AB_INTERACTIVE_ENABLED switch. Rules:
//   - "" and unknown types behave as "invisible"; "none" never challenges.
//   - "pow" escalates to PoW in both phases; "interactive" does too and adds the puzzle
//     only when interactiveEnabled and mode != "permissive" (guardrail 1: permissive never
//     gets an interactive challenge; there "interactive" degrades to "invisible", like the engine).
//   - the puzzle never follows a request/sensor step directly; PoW always comes first.
func ResolveChallengeLadder(mode, challengeType string, interactiveEnabled bool) ChallengeLadder {
	switch challengeType {
	case ChallengeNone:
		return ChallengeLadder{Request: StepAllow, Sensor: StepAllow, Challenge: StepAllow}
	case ChallengePow:
		return ChallengeLadder{Request: StepPow, Sensor: StepPow, Challenge: StepAllow}
	case ChallengeCaptcha:
		if mode == "permissive" { // guardrail 1: no interactive challenge in permissive mode
			return ChallengeLadder{Request: StepInvisible, Sensor: StepAllow, Challenge: StepAllow}
		}
		return ChallengeLadder{Request: StepPow, Sensor: StepPow, Challenge: StepAllow}
	case ChallengeInteractive:
		if mode == "permissive" {
			return ChallengeLadder{Request: StepInvisible, Sensor: StepAllow, Challenge: StepAllow}
		}
		l := ChallengeLadder{Request: StepPow, Sensor: StepPow, Challenge: StepAllow}
		if interactiveEnabled {
			l.Challenge = StepPuzzle
		}
		return l
	default: // "invisible", "" and unknown
		return ChallengeLadder{Request: StepInvisible, Sensor: StepAllow, Challenge: StepAllow}
	}
}

// ChallengeCSP returns ChallengeCSPTemplate with nonce substituted (both placeholders).
func ChallengeCSP(nonce string) string {
	return strings.ReplaceAll(ChallengeCSPTemplate, NonceToken, nonce)
}

// ConversionEvent is published on ConversionSubject (schema: conversion-event.schema.json).
type ConversionEvent struct {
	EventID      string    `json:"event_id"` // UUIDv7
	TS           time.Time `json:"ts"`
	OrgID        string    `json:"org_id"`
	LinkID       string    `json:"link_id"`
	RequestID    string    `json:"request_id"`
	ConversionID string    `json:"conversion_id"`
	Value        float64   `json:"value"`
	Currency     string    `json:"currency"` // ISO 4217 or ""
	Source       string    `json:"source"`   // pixel|postback
}

// Conversion sources.
const (
	ConversionSourcePixel    = "pixel"
	ConversionSourcePostback = "postback"
)

// LoginRiskEvent is published on LoginSubject (schema: login-risk-event.schema.json).
// The username is never stored raw: UserHash = HMAC(per-org key, username).
type LoginRiskEvent struct {
	EventID   string    `json:"event_id"` // UUIDv7
	TS        time.Time `json:"ts"`
	OrgID     string    `json:"org_id"`
	RequestID string    `json:"request_id"`
	UserHash  string    `json:"user_hash"`
	IPHash    string    `json:"ip_hash"`
	DeviceID  string    `json:"device_id"`
	UAHash    string    `json:"ua_hash"`
	Outcome   string    `json:"outcome"` // attempt|success|failure
	PwFPHash  string    `json:"pw_fp_hash"`
	Risk      float64   `json:"risk"`
	Flags     []string  `json:"flags"`  // stuffing|spray|velocity|new_device|...
	Action    string    `json:"action"` // allow|challenge|block
}

// Login outcomes and actions.
const (
	LoginAttempt = "attempt"
	LoginSuccess = "success"
	LoginFailure = "failure"

	LoginActionAllow     = "allow"
	LoginActionChallenge = "challenge"
	LoginActionBlock     = "block"
)

// ModelMode values of ModelRegistry.Mode.
const (
	ModelRegistryShadow = "shadow"
	ModelRegistryActive = "active"
)

// ModelRegistry is the JSON at ab:model:active (architecture 16.5).
type ModelRegistry struct {
	Version    string   `json:"version"`
	SHA256     string   `json:"sha256"` // hex of the model file
	File       string   `json:"file"`   // relative to AB_MODEL_DIR
	Mode       string   `json:"mode"`   // shadow|active
	ActiveOrgs []string `json:"activeOrgs,omitempty"`
}

// ModelChangedEventType is the ConfigEvent.Type sent on ConfigEventsChannel when the registry changes.
const ModelChangedEventType = "model.changed"

// SensorManifest is sensor/dist/manifest.json (v1 and v2; v1 parses with Variants nil).
type SensorManifest struct {
	BuildID       string             `json:"buildId"`
	File          string             `json:"file"`
	SRI           string             `json:"sri"`
	SchemaVersion int                `json:"schemaVersion"` // 1 or 2
	CreatedAt     string             `json:"createdAt"`
	Variants      []ManifestVariant  `json:"variants,omitempty"`  // v2
	Beacon        *ManifestBeacon    `json:"beacon,omitempty"`    // v2
	Challenge     *ManifestChallenge `json:"challenge,omitempty"` // v2
}

// ManifestVariant is one polymorphic sensor variant (served at /__ab/s/{buildId}.{id}.js).
type ManifestVariant struct {
	ID   int    `json:"id"`
	File string `json:"file"`
	SRI  string `json:"sri"`
}

// ManifestBeacon is the beacon script entry.
type ManifestBeacon struct {
	File string `json:"file"`
	SRI  string `json:"sri"`
}

// ManifestChallenge is the challenge script + PoW worker entry.
type ManifestChallenge struct {
	File      string `json:"file"`
	SRI       string `json:"sri"`
	Worker    string `json:"worker"`
	WorkerSRI string `json:"workerSri"`
}

// Redis keys (architecture 16.8).

// PowKey returns ab:pow:{cid} (STRING JSON PowSnapshot, GETDEL, TTL 120 s).
func PowKey(cid string) string { return "ab:pow:" + cid }

// KeyHistKey returns ab:kh:{kid} (HASH first,last,n,days,human,bot; TTL 90 d).
func KeyHistKey(kid string) string { return "ab:kh:" + kid }

// KeyHistDevicesKey returns ab:kh:dh:{kid} (HLL of device hashes, TTL 24 h).
func KeyHistDevicesKey(kid string) string { return "ab:kh:dh:" + kid }

// KeyHistUAKey returns ab:kh:ua:{kid} (HLL of UA families, TTL 24 h).
func KeyHistUAKey(kid string) string { return "ab:kh:ua:" + kid }

// PATKey returns ab:pat:{tid} (valid Private Access Token marker, TTL 90 s).
func PATKey(tid string) string { return "ab:pat:" + tid }

// BotAuthDirKey returns ab:botauth:dir:{host} (cached key directory).
func BotAuthDirKey(host string) string { return "ab:botauth:dir:" + host }

// NavDeviceKey returns ab:nav:d:{deviceId} (ZSET score ts ms, member slugHash:rid).
func NavDeviceKey(deviceID string) string { return "ab:nav:d:" + deviceID }

// NavIPKey returns ab:nav:i:{ipHash} (ZSET like NavDeviceKey).
func NavIPKey(ipHash string) string { return "ab:nav:i:" + ipHash }

// Nav404Key returns ab:nav:404:{ipHash} (counter, TTL 10 min).
func Nav404Key(ipHash string) string { return "ab:nav:404:" + ipHash }

// HPDeviceKey returns ab:hp:d:{deviceId} (honeypot/canary flag, TTL 24 h).
func HPDeviceKey(deviceID string) string { return "ab:hp:d:" + deviceID }

// HPKidKey returns ab:hp:k:{kid}.
func HPKidKey(kid string) string { return "ab:hp:k:" + kid }

// HPIPKey returns ab:hp:i:{ipHash}.
func HPIPKey(ipHash string) string { return "ab:hp:i:" + ipHash }

// DecoyDeviceKey returns ab:decoy:d:{deviceId} (generated-decoy followed flag, TTL 24 h).
func DecoyDeviceKey(deviceID string) string { return "ab:decoy:d:" + deviceID }

// CIDKey returns ab:cid:{rid} (STRING JSON CIDRecord, TTL 7 d).
func CIDKey(rid string) string { return "ab:cid:" + rid }

// CIDSeenKey returns ab:cid:seen:{rid} (beacon accepted once, TTL 7 d).
func CIDSeenKey(rid string) string { return "ab:cid:seen:" + rid }

// ModelActiveKey is the Redis STRING holding the ModelRegistry JSON.
const ModelActiveKey = "ab:model:active"

// LoginKeyPrefix is the prefix of the credential-abuse counters (ab:login:*).
const LoginKeyPrefix = "ab:login:"

// LoginSprayKey returns ab:login:spray:{orgId}:{pwFp} (HLL of user hashes sharing one password fingerprint, TTL 1 h).
func LoginSprayKey(orgID, pwFP string) string { return LoginKeyPrefix + "spray:" + orgID + ":" + pwFP }

// LoginFailUserKey returns ab:login:fu:{orgId}:{userHash} (failed-login counter per account).
func LoginFailUserKey(orgID, userHash string) string {
	return LoginKeyPrefix + "fu:" + orgID + ":" + userHash
}

// LoginFailIPKey returns ab:login:fi:{orgId}:{ipHash} (HLL/counter of accounts failed from one ipHash).
func LoginFailIPKey(orgID, ipHash string) string {
	return LoginKeyPrefix + "fi:" + orgID + ":" + ipHash
}

// LoginDevicesKey returns ab:login:dev:{orgId}:{userHash} (set of device ids seen for an account).
func LoginDevicesKey(orgID, userHash string) string {
	return LoginKeyPrefix + "dev:" + orgID + ":" + userHash
}
