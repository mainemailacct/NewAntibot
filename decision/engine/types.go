// Package engine defines the decision engine contract (architecture §6).
// The implementation is provided by T-002.
package engine

import (
	"context"
	"net/netip"
	"time"

	"antibot/decision/signal"
)

// Mode is the protection strictness: "strict" | "balanced" | "permissive".
type Mode string

// ChallengeType is "none" | "invisible" | "pow" | "interactive" | "captcha".
type ChallengeType string

// BotAction is "decoy" | "tarpit" | "block" | "notfound".
type BotAction string

// Action is "ALLOW" | "CHALLENGE" | "BLOCK" | "DECEIVE" | "WHITELIST".
type Action string

// Mode values.
const (
	ModeStrict     Mode = "strict"
	ModeBalanced   Mode = "balanced"
	ModePermissive Mode = "permissive"
)

// ChallengeType values.
const (
	ChallengeNone        ChallengeType = "none"
	ChallengeInvisible   ChallengeType = "invisible"
	ChallengePoW         ChallengeType = "pow"
	ChallengeInteractive ChallengeType = "interactive"
	// ChallengeCaptcha is the org's external CAPTCHA provider page (architecture 18.2); the edge falls back to pow without a provider.
	ChallengeCaptcha ChallengeType = "captcha"
)

// BotAction values.
const (
	BotActionDecoy  BotAction = "decoy"
	BotActionTarpit BotAction = "tarpit"
	BotActionBlock  BotAction = "block"
	// BotActionNotFound answers bots with the edge's unknown-slug 404 page (architecture 18.1).
	BotActionNotFound BotAction = "notfound"
)

// Action values.
const (
	ActionAllow     Action = "ALLOW"
	ActionChallenge Action = "CHALLENGE"
	ActionBlock     Action = "BLOCK"
	ActionDeceive   Action = "DECEIVE"
	ActionWhitelist Action = "WHITELIST"
)

// Thresholds are risk cut-offs in [0,100].
type Thresholds struct{ Challenge, Bot float64 }

// Policy is the per-link protection policy applied to a decision.
type Policy struct {
	Mode            Mode
	ChallengeType   ChallengeType
	BotAction       BotAction
	Thresholds      *Thresholds        // nil -> mode defaults
	WeightOverrides map[string]float64 // signal ID -> weight
	DisabledSignals []string
	// ModelMode controls the ML scorer (architecture 16.5): "" or ModelOff = off,
	// ModelShadow = computed and reported but not added to the log-odds, ModelActive = added.
	ModelMode ModelMode
	// EscalateOn is the escalation floor (architecture 16.1 step 2a): in the sensor phase of a
	// strict or balanced link, an action that would be ALLOW becomes CHALLENGE when one of these
	// signals fired with points > 0. Never applied in permissive mode; never changes a veto,
	// a whitelist hit, BOT or DECEIVE; no effect when the challenge type is "none".
	EscalateOn []string
}

// ModelMode is the per-decision ML scorer mode.
type ModelMode string

// ModelMode values.
const (
	ModelOff    ModelMode = "off"
	ModelShadow ModelMode = "shadow"
	ModelActive ModelMode = "active"
)

// Contribution is one signal's effect on the score.
type Contribution struct {
	SignalID                          string
	Layer                             signal.Layer
	Category                          signal.Category
	Score, Confidence, Weight, Points float64 // Points = log-odds actually added (after layer cap scaling)
	Detail                            string
}

// Decision is the engine output.
type Decision struct {
	RequestID     string
	Phase         signal.Phase // "" (M1) or the phase the decision was made in
	Action        Action
	ChallengeType ChallengeType // set when Action == CHALLENGE
	BotAction     BotAction     // echo of policy
	Risk          float64       // 0..100
	LogOdds       float64
	Category      signal.Category
	Contributions []Contribution // sorted by |Points| desc, zero-point signals omitted
	LayerTotals   map[signal.Layer]float64
	VetoedBy      string             // signal ID, or "whitelist"
	Degraded      []string           // collector names that errored or timed out
	Reasons       []string           // top 3 human-readable reasons
	Features      map[string]float64 // signal ID -> Score*Confidence (0 for silent collectors' defs) - ML feature vector
	EngineVersion string
	Duration      time.Duration

	// ML scorer outcome (architecture 16.5); zero values when the model is off.
	ModelLogOdds float64 // clamp(logit(p) - z_rule, -3, +3), reported even in shadow mode
	ModelVersion string  // version of the model that produced ModelLogOdds
	ModelApplied bool    // true when ModelLogOdds was added to LogOdds (mode active)

	// EscalatedBy is the signal ID that turned an ALLOW into a CHALLENGE through
	// Policy.EscalateOn (architecture 16.1 step 2a); "" otherwise.
	EscalatedBy string
}

// WhitelistChecker reports whether ip is whitelisted for org orgID (CC-1: a
// whitelist never crosses org boundaries; a platform-wide "_global" set may
// additionally apply). The engine passes rc.OrgID.
type WhitelistChecker interface {
	Contains(orgID string, ip netip.Addr) bool
}

// Model is a pluggable ML scorer (M3) returning a log-odds adjustment.
type Model interface {
	Name() string
	Predict(features map[string]float64) (logOdds float64, err error)
}

// Config configures the engine.
type Config struct {
	Bias             float64       // default -3.0
	LayerCapPos      float64       // default 4.0 (max positive points per layer)
	LayerCapNeg      float64       // default 2.0 (max negative points per layer, absolute)
	CollectorTimeout time.Duration // default 25ms; applies to collectors that do I/O in the request phase
	// SensorCollectorTimeout is the timeout of I/O collectors in the sensor phase (default 50ms).
	// CPU-only collectors (signal.InlineCollector) run inline without any timeout.
	SensorCollectorTimeout time.Duration
	Registry               *signal.Registry
	Whitelist              WhitelistChecker // may be nil
	Model                  Model            // may be nil (M1: nil)
	Version                string
}

// Engine turns a RequestContext and Policy into a Decision.
type Engine interface {
	Decide(ctx context.Context, rc *signal.RequestContext, p Policy) Decision
}
