package contract

import "time"

// LinkConfig is the JSON stored at ab:link:{host}:{slug} (schema: contracts/schemas/link-config.schema.json).
type LinkConfig struct {
	V                  int               `json:"v"`
	ID                 string            `json:"id"`
	OrgID              string            `json:"orgId"`
	Host               string            `json:"host"`
	Slug               string            `json:"slug"`
	DestinationURL     string            `json:"destinationUrl"`
	Status             string            `json:"status"` // active|paused|disabled|disabled_abuse
	Protection         Protection        `json:"protection"`
	Targeting          []TargetingRule   `json:"targeting"`
	GeoFence           *GeoFence         `json:"geoFence"`
	ExpiresAt          *time.Time        `json:"expiresAt"`
	ClickCap           *int64            `json:"clickCap"`
	ParamMode          string            `json:"paramMode"` // destination_wins|incoming_wins|drop_incoming
	AppendParams       map[string]string `json:"appendParams"`
	FallbackURL        *string           `json:"fallbackUrl"`
	OrgDefaultDecoyURL *string           `json:"orgDefaultDecoyUrl"`
	UpdatedAt          time.Time         `json:"updatedAt"`
	// M3 additions (architecture 16.6, 16.4); omitted when zero.
	Tracking *Tracking `json:"tracking,omitempty"`
	Canary   bool      `json:"canary,omitempty"` // canary link: any request-phase click is a bot signal
}

// Tracking configures click ids and the landing beacon (architecture 16.6).
// When ClickID or Beacon is on, destination redirects carry <ClickIDParam>=<cid>.
type Tracking struct {
	ClickID      bool   `json:"clickId"`
	ClickIDParam string `json:"clickIdParam,omitempty"` // default DefaultClickIDParam
	Beacon       bool   `json:"beacon"`
}

// Link status values.
const (
	StatusActive        = "active"
	StatusPaused        = "paused"
	StatusDisabled      = "disabled"
	StatusDisabledAbuse = "disabled_abuse"
)

// Param mode values.
const (
	ParamDestinationWins = "destination_wins"
	ParamIncomingWins    = "incoming_wins"
	ParamDropIncoming    = "drop_incoming"
)

// Protection is the per-link protection policy.
type Protection struct {
	Mode          string  `json:"mode"`          // strict|balanced|permissive
	ChallengeType string  `json:"challengeType"` // none|invisible|pow|interactive (see ResolveChallengeLadder)
	BotAction     string  `json:"botAction"`     // decoy|tarpit|block|notfound
	DecoyURL      *string `json:"decoyUrl"`
	// Sensor is auto|always|adaptive|off; "" means auto (architecture 15.7).
	Sensor string `json:"sensor,omitempty"`
	// Overrides tunes signal weights / disables signals for this link.
	Overrides *Overrides `json:"overrides,omitempty"`
}

// Overrides map onto engine.Policy.WeightOverrides / DisabledSignals.
type Overrides struct {
	Weights  map[string]float64 `json:"weights,omitempty"`  // signal ID -> weight in [-5, 5]
	Disabled []string           `json:"disabled,omitempty"` // signal IDs
}

// TargetingRule routes matching visitors to another destination. Rules are
// evaluated by Priority descending; an omitted match field matches anything.
type TargetingRule struct {
	ID             string      `json:"id"`
	Priority       int         `json:"priority"`
	Match          TargetMatch `json:"match"`
	DestinationURL string      `json:"destinationUrl"`
}

// TargetMatch lists the visitor attributes a TargetingRule matches.
type TargetMatch struct {
	Countries []string `json:"countries,omitempty"`
	Devices   []string `json:"devices,omitempty"`
	OS        []string `json:"os,omitempty"`
}

// GeoFence restricts (mode "allow") or blocks (mode "deny") countries.
type GeoFence struct {
	Mode      string   `json:"mode"` // allow|deny
	Countries []string `json:"countries"`
}

// DomainConfig is the JSON stored at ab:domain:{host}.
type DomainConfig struct {
	OrgID           string  `json:"orgId"`
	Verified        bool    `json:"verified"`
	DefaultDecoyURL *string `json:"defaultDecoyUrl"`
}

// ConfigEvent is the message published on ConfigEventsChannel.
type ConfigEvent struct {
	Type   string `json:"type"` // link.upsert|link.delete|domain.upsert|domain.delete|whitelist.changed
	Host   string `json:"host,omitempty"`
	Slug   string `json:"slug,omitempty"`
	LinkID string `json:"linkId,omitempty"`
	OrgID  string `json:"orgId,omitempty"` // whitelist.changed: the org whose set changed
}

// ConfigEvent type values.
const (
	EventLinkUpsert       = "link.upsert"
	EventLinkDelete       = "link.delete"
	EventDomainUpsert     = "domain.upsert"
	EventDomainDelete     = "domain.delete"
	EventWhitelistChanged = "whitelist.changed"
)

// FlaggedIP is the JSON stored at ab:ip:flagged:{ipHash}.
type FlaggedIP struct {
	Reason string    `json:"reason"`
	Risk   float64   `json:"risk"`
	TS     time.Time `json:"ts"`
}

// SignalRecord is one entry of DecisionEvent.Signals.
type SignalRecord struct {
	ID     string  `json:"id"`
	Layer  uint8   `json:"layer"`
	Score  float64 `json:"score"`
	Conf   float64 `json:"conf"`
	Weight float64 `json:"weight"`
	Points float64 `json:"points"`
}

// DecisionEvent is published on DecisionSubject (schema: contracts/schemas/decision-event.schema.json).
type DecisionEvent struct {
	EventID       string    `json:"event_id"`   // UUIDv7
	EventType     string    `json:"event_type"` // decision|challenge_pass|challenge_fail
	TS            time.Time `json:"ts"`
	RequestID     string    `json:"request_id"`
	OrgID         string    `json:"org_id"`
	LinkID        string    `json:"link_id"`
	Host          string    `json:"host"`
	Slug          string    `json:"slug"`
	Action        string    `json:"action"`  // ALLOW|CHALLENGE|BLOCK|DECEIVE|WHITELIST|NONE
	Outcome       string    `json:"outcome"` // destination|targeted|decoy|tarpit|block|bot_404|challenge|fallback|not_found|expired|paused|capped|geofenced
	DestHost      string    `json:"dest_host"`
	Risk          float64   `json:"risk"`
	LogOdds       float64   `json:"log_odds"`
	Mode          string    `json:"mode"`
	ChallengeType string    `json:"challenge_type"`
	BotAction     string    `json:"bot_action"`
	Category      string    `json:"category"`
	IsHuman       bool      `json:"is_human"`
	VerifiedAgent bool      `json:"verified_agent"`
	Whitelisted   bool      `json:"whitelisted"`
	Country       string    `json:"country"`
	ASN           uint32    `json:"asn"`
	ASNClass      string    `json:"asn_class"`
	DeviceType    string    `json:"device_type"`
	OS            string    `json:"os"`
	Browser       string    `json:"browser"`
	BrowserMajor  int       `json:"browser_major"`
	InApp         string    `json:"in_app"`
	IPHash        string    `json:"ip_hash"`
	JA4           string    `json:"ja4"`
	JA3Hash       string    `json:"ja3_hash"`
	H2FP          string    `json:"h2_fp"`
	HeaderFP      string    `json:"header_fp"`
	TCPOS         string    `json:"tcp_os"`
	UAHash        string    `json:"ua_hash"` // first 16 hex of sha256(UA)

	// M2 additions (architecture 15.8); omitted when zero.
	Phase       string `json:"phase,omitempty"`        // request (default) | sensor
	DeviceHash  string `json:"device_hash,omitempty"`  // see signal.DeviceHash
	SensorMS    uint32 `json:"sensor_ms,omitempty"`    // collection duration reported by the sensor
	SensorBuild string `json:"sensor_build,omitempty"` // sensor bundle build id

	// M3 additions (architecture 16.8). Zero values are omitted; the ingest worker
	// must apply the defaults kid "", model_log_odds 0, model_version "",
	// model_applied false, pow_ms 0 and variant -1 (none) when a field is absent.
	// Variant is a pointer because 0 is a valid variant id.
	Kid          string  `json:"kid,omitempty"`
	ModelLogOdds float64 `json:"model_log_odds,omitempty"`
	ModelVersion string  `json:"model_version,omitempty"`
	ModelApplied bool    `json:"model_applied,omitempty"`
	PowMS        uint32  `json:"pow_ms,omitempty"`
	Variant      *int    `json:"variant,omitempty"`

	// M5 additions (architecture 18.2, 18.3); omitted when empty, ingest stores "" when absent.
	// Never the provider token or the secret.
	CaptchaProvider   string `json:"captcha_provider,omitempty"`   // provider of the captcha page served or verified
	CaptchaStatus     string `json:"captcha_status,omitempty"`     // solved | failed | error (verification events)
	InteractiveReason string `json:"interactive_reason,omitempty"` // escalation | link (interactive step issued)

	Signals       []SignalRecord     `json:"signals"`
	Degraded      []string           `json:"degraded"`
	Features      map[string]float64 `json:"features,omitempty"`
	LatencyUS     uint32             `json:"latency_us"`
	EngineVersion string             `json:"engine_version"`
}

// Event type values.
const (
	EventTypeDecision      = "decision"
	EventTypeChallengePass = "challenge_pass"
	EventTypeChallengeFail = "challenge_fail"
	// EventTypeBehavior is the post-hoc beacon event (phase beacon); never changes a final verdict.
	EventTypeBehavior = "behavior"
	// EventTypeHoneypot is a honeypot anchor hit; never changes a final verdict.
	EventTypeHoneypot = "honeypot"
)

// Event outcome values added in M3 (architecture 16.8).
const (
	OutcomePow    = "pow"    // PoW page served
	OutcomePuzzle = "puzzle" // puzzle page served
	OutcomeDecoy  = "decoy"  // bot action served a decoy (also: generated-decoy page requests)
	// OutcomeBot404 is the bot action "notfound" (architecture 18.1); not_found stays reserved for unknown slugs.
	OutcomeBot404 = "bot_404"
	// OutcomeCloaked is a verified crawler / link-preview bot answered with the cloaking page (404 or a set HTML page)
	// instead of the destination (AB_CLOAK_VERIFIED_AGENTS).
	OutcomeCloaked = "cloaked"
)

// Event phase values (DecisionEvent.Phase).
const (
	PhaseRequest = "request"
	PhaseSensor  = "sensor"
	// M3 (architecture 16.1).
	PhaseChallenge = "challenge"
	PhaseBeacon    = "beacon"
)
