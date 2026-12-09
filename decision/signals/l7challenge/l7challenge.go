// Package l7challenge turns the edge's PoW, puzzle, device-key and Private
// Access Token attrs (architecture 16.3, 16.9) into signals. It performs no
// I/O. Solving PoW is not evidence of a human (real-browser bots solve it), so
// l7.pow.solved has weight 0; failing or faking it is evidence.
package l7challenge

import (
	"context"
	"math"
	"strconv"

	"antibot/decision/signal"
	"antibot/internal/contract"
)

// Signal IDs.
const (
	IDPowSolved    = "l7.pow.solved"
	IDPowFailed    = "l7.pow.failed"
	IDPowTooFast   = "l7.pow.too_fast"
	IDPuzzleSolved = "l7.puzzle.solved"
	IDPuzzleFailed = "l7.puzzle.failed"
	IDKeyInvalid   = "l7.key.invalid"
	IDPATValid     = "l7.pat.valid"

	IDCaptchaSolved   = "l7.captcha.solved"
	IDCaptchaFailed   = "l7.captcha.failed"
	IDCaptchaLowScore = "l7.captcha.low_score"
)

// Attr keys and values written by the edge's external CAPTCHA verification (architecture 18.2).
const (
	AttrCaptchaStatus   = "captcha_status"   // solved | failed | error (error produces no signal)
	AttrCaptchaProvider = "captcha_provider" // turnstile | hcaptcha | recaptcha_v2 | recaptcha_v3
	AttrCaptchaScore    = "captcha_score"    // recaptcha_v3 score
	AttrCaptchaReason   = "captcha_reason"   // failure reason; "low_score" selects l7.captcha.low_score

	CaptchaSolved = "solved"
	CaptchaFailed = "failed"
	CaptchaError  = "error"
	// CaptchaLowScore is the AttrCaptchaReason of a v3 score below the org's minimum.
	CaptchaLowScore = "low_score"
)

// Too-fast model. A PoW with b leading-zero bits needs 2^b hashes on average
// (the solve time is exponentially distributed). RefHashesPerSec is a fast
// browser (WASM/JS, one core) and RefArgonHashesPerSec the same for the
// Argon2id variant; native or GPU solvers that beat them are what the rule
// finds. A solve whose server-measured issue-to-verify time is below
// TooFastStart x the expected time starts to count (probability of a lucky human
// solve at that ratio is 1 - exp(-ratio), about 2 %), and it reaches full
// strength at TooFastFull x the expected time. Puzzles easier than MinExpectedMs
// are ignored because network and page load dominate their elapsed time.
const (
	RefHashesPerSec      = 2_000_000.0
	RefArgonHashesPerSec = 500.0
	TooFastStart         = 1.0 / 50
	TooFastFull          = 1.0 / 500
	MinExpectedMs        = 200.0
)

var defs = []signal.Def{
	{ID: IDPowSolved, Layer: signal.LayerChallenge, DefaultWeight: 0,
		Description: "Proof of work solved (informational: real-browser bots solve it too)"},
	{ID: IDPowFailed, Layer: signal.LayerChallenge, DefaultWeight: 3.0, Category: signal.CatAutomationTool,
		Description: "Proof of work failed: wrong nonce or bad, expired or already used ticket"},
	{ID: IDPowTooFast, Layer: signal.LayerChallenge, DefaultWeight: 2.0, Category: signal.CatAutomationTool,
		Description: "PoW solved far faster than the difficulty needs at the reference hash rate (native/GPU solver); ignored when the expected time is under 200 ms"},
	{ID: IDPuzzleSolved, Layer: signal.LayerChallenge, DefaultWeight: -1.0,
		Description: "Interactive puzzle solved"},
	{ID: IDPuzzleFailed, Layer: signal.LayerChallenge, DefaultWeight: 2.5, Category: signal.CatAutomationTool,
		Description: "Interactive puzzle answered wrongly"},
	{ID: IDKeyInvalid, Layer: signal.LayerChallenge, DefaultWeight: 4.0, Category: signal.CatAutomationTool, Veto: signal.VetoBot,
		Description: "Device key proof is invalid (thumbprint does not match the kid or bad signature); an absent key is neutral"},
	{ID: IDCaptchaSolved, Layer: signal.LayerChallenge, DefaultWeight: 0,
		Description: "External CAPTCHA solved (informational: CAPTCHA farms and some bots solve them)"},
	{ID: IDCaptchaFailed, Layer: signal.LayerChallenge, DefaultWeight: 3.0, Category: signal.CatAutomationTool,
		Description: "External CAPTCHA failed: provider rejected the token, wrong hostname, stale or wrong action; a provider outage is not a failure"},
	{ID: IDCaptchaLowScore, Layer: signal.LayerChallenge, DefaultWeight: 2.0, Category: signal.CatAutomationTool,
		Description: "reCAPTCHA v3 score below the organisation's minimum"},
	{ID: IDPATValid, Layer: signal.LayerChallenge, DefaultWeight: -1.5,
		Description: "Valid Private Access Token (RFC 9577/9578) presented"},
}

// Defs returns the signal Defs (used by the catalogue generator).
func Defs() []signal.Def { return append([]signal.Def(nil), defs...) }

// ExpectedMs returns the mean solve time in milliseconds of a PoW with the given
// algorithm and difficulty at the reference hash rate.
func ExpectedMs(alg string, bits int) float64 {
	rate := RefHashesPerSec
	if alg == contract.PowAlgArgon2id {
		rate = RefArgonHashesPerSec
	}
	return math.Exp2(float64(bits)) / rate * 1000
}

type collector struct{}

// New returns the L7 challenge collector.
func New() signal.Collector { return collector{} }

func (collector) Name() string        { return "l7challenge" }
func (collector) Layer() signal.Layer { return signal.LayerChallenge }
func (collector) Defs() []signal.Def  { return Defs() }
func (collector) Inline() bool        { return true }
func (collector) Phases() []signal.Phase {
	return []signal.Phase{signal.PhaseChallenge, signal.PhaseSensor}
}

// Collect implements signal.Collector. It never fails.
func (collector) Collect(_ context.Context, rc *signal.RequestContext) ([]signal.Signal, error) {
	if rc == nil || len(rc.Attrs) == 0 {
		return nil, nil
	}
	a := rc.Attrs
	var out []signal.Signal
	add := func(id string, score, conf float64, detail string, veto signal.Veto) {
		out = append(out, signal.Signal{ID: id, Layer: signal.LayerChallenge, Score: score, Confidence: conf, Veto: veto, Detail: detail})
	}
	switch a[signal.AttrPowStatus] {
	case signal.PowSolved:
		add(IDPowSolved, 1, 1, "proof of work solved", signal.VetoNone)
		if s := tooFast(a); s > 0 {
			add(IDPowTooFast, s, 0.7, "PoW solved faster than the reference hash rate allows", signal.VetoNone)
		}
	case signal.PowFailed:
		add(IDPowFailed, 1, 1, "proof of work failed", signal.VetoNone)
	}
	switch a[signal.AttrPuzzleStatus] {
	case signal.PuzzleSolved:
		add(IDPuzzleSolved, 1, 0.9, "puzzle solved", signal.VetoNone)
	case signal.PuzzleFailed:
		add(IDPuzzleFailed, 1, 0.9, "puzzle failed", signal.VetoNone)
	}
	switch a[AttrCaptchaStatus] {
	case CaptchaSolved:
		add(IDCaptchaSolved, 1, 1, "external CAPTCHA solved ("+a[AttrCaptchaProvider]+")", signal.VetoNone)
	case CaptchaFailed:
		if a[AttrCaptchaReason] == CaptchaLowScore {
			add(IDCaptchaLowScore, 1, 0.8, "reCAPTCHA v3 score "+a[AttrCaptchaScore]+" below the minimum", signal.VetoNone)
		} else {
			add(IDCaptchaFailed, 1, 1, "external CAPTCHA failed ("+a[AttrCaptchaProvider]+")", signal.VetoNone)
		}
	}
	if a[signal.AttrKeyStatus] == signal.KeyInvalid {
		add(IDKeyInvalid, 1, 1, "invalid device key proof", signal.VetoBot)
	}
	if a[signal.AttrPAT] == signal.PATValid {
		add(IDPATValid, 1, 0.9, "valid private access token", signal.VetoNone)
	}
	return out, nil
}

// tooFast returns the strength in [0,1] of the too-fast rule for solved PoW attrs.
func tooFast(a map[string]string) float64 {
	bits, err1 := strconv.Atoi(a[signal.AttrPowBits])
	el, err2 := strconv.ParseFloat(a[signal.AttrPowElapsedMs], 64)
	if err1 != nil || err2 != nil || bits <= 0 || el < 0 {
		return 0
	}
	exp := ExpectedMs(a[signal.AttrPowAlg], bits)
	if exp < MinExpectedMs {
		return 0
	}
	r := el / exp
	switch {
	case r >= TooFastStart:
		return 0
	case r <= TooFastFull:
		return 1
	}
	return (TooFastStart - r) / (TooFastStart - TooFastFull)
}
