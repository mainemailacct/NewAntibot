package captcha

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Verification statuses (attr captcha_status).
const (
	StatusSolved = "solved"
	StatusFailed = "failed"
	StatusError  = "error"
)

// Failure reasons (attr captcha_reason).
const (
	ReasonRejected = "rejected" // the provider answered success=false
	ReasonHostname = "hostname"
	ReasonStale    = "stale"
	ReasonLowScore = "low_score"
	ReasonAction   = "action"
	ReasonNoToken  = "no_token"
)

// Default siteverify endpoints per provider family.
var defaultURLs = map[string]string{
	"turnstile": "https://challenges.cloudflare.com/turnstile/v0/siteverify",
	"hcaptcha":  "https://api.hcaptcha.com/siteverify",
	"recaptcha": "https://www.google.com/recaptcha/api/siteverify",
}

// Timeout is the siteverify deadline.
const Timeout = 3 * time.Second

// MaxAge is how old the provider's challenge_ts may be.
const MaxAge = 300 * time.Second

// devTestHostnames are the hostnames the providers' published test keys answer with; they are tolerated
// only when Client.Dev is set (AB_ENV=dev), like an empty hostname.
var devTestHostnames = map[string]bool{"example.com": true, "dummy-key-pass": true, "testkey.google.com": true}

// Client verifies provider response tokens server-side.
type Client struct {
	HTTP *http.Client
	// URLs overrides the siteverify endpoint per family (dev only; AB_CAPTCHA_VERIFY_URL_*).
	URLs map[string]string
	// Dev tolerates an empty or test-key hostname (AB_ENV=dev).
	Dev bool
	Now func() time.Time
}

// Result is the outcome of one verification.
type Result struct {
	Status   string  // solved | failed | error
	Reason   string  // failure reason or error detail (no secrets, no token)
	Score    float64 // reCAPTCHA v3 score (0 otherwise)
	HasScore bool
}

type siteverifyResp struct {
	Success     bool     `json:"success"`
	ChallengeTS string   `json:"challenge_ts"`
	Hostname    string   `json:"hostname"`
	Action      string   `json:"action"`
	Score       *float64 `json:"score"`
	ErrorCodes  []string `json:"error-codes"`
}

// Verify posts secret+response (+idempotency_key for Turnstile, never remoteip) with a 3 s timeout and applies
// the rules of architecture 18.2. host is the request host without port; cid keys Turnstile idempotency.
func (c *Client) Verify(ctx context.Context, cfg OrgConfig, token, host, cid string) Result {
	fam := Family(cfg.Provider)
	if token == "" || len(token) > 4096 {
		return Result{Status: StatusFailed, Reason: ReasonNoToken}
	}
	endpoint := defaultURLs[fam]
	if u := c.URLs[fam]; u != "" {
		endpoint = u
	}
	if endpoint == "" {
		return Result{Status: StatusError, Reason: "no_endpoint"}
	}
	form := url.Values{"secret": {cfg.Secret}, "response": {token}}
	if fam == "turnstile" && cid != "" {
		form.Set("idempotency_key", cid)
	}
	cctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return Result{Status: StatusError, Reason: "request"}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return Result{Status: StatusError, Reason: "network"}
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 500 {
		return Result{Status: StatusError, Reason: "http_5xx"}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return Result{Status: StatusError, Reason: "read"}
	}
	var sv siteverifyResp
	if json.Unmarshal(body, &sv) != nil {
		return Result{Status: StatusError, Reason: "bad_response"}
	}
	for _, code := range sv.ErrorCodes {
		if code == "missing-input-secret" || code == "invalid-input-secret" {
			return Result{Status: StatusError, Reason: "bad_secret"} // operator misconfiguration: the visitor is not at fault
		}
	}
	r := Result{}
	if sv.Score != nil {
		r.Score, r.HasScore = *sv.Score, true
	}
	if !sv.Success {
		r.Status, r.Reason = StatusFailed, ReasonRejected
		return r
	}
	if !c.hostOK(sv.Hostname, host) {
		r.Status, r.Reason = StatusFailed, ReasonHostname
		return r
	}
	now := time.Now()
	if c.Now != nil {
		now = c.Now()
	}
	ts, err := time.Parse(time.RFC3339, sv.ChallengeTS)
	if err != nil || now.Sub(ts) > MaxAge || ts.Sub(now) > MaxAge {
		r.Status, r.Reason = StatusFailed, ReasonStale
		return r
	}
	if cfg.Provider == ProviderRecaptchaV3 {
		if sv.Action != Action {
			r.Status, r.Reason = StatusFailed, ReasonAction
			return r
		}
		if !r.HasScore || r.Score < cfg.MinScore {
			r.Status, r.Reason = StatusFailed, ReasonLowScore
			return r
		}
	}
	r.Status = StatusSolved
	return r
}

func (c *Client) hostOK(got, want string) bool {
	got = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(got), "."))
	if got != "" && got == strings.ToLower(want) {
		return true
	}
	return c.Dev && (got == "" || devTestHostnames[got])
}
