package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"

	"antibot/decision/engine"
	"antibot/decision/signals/l7challenge"
	"antibot/edge/internal/captcha"
	"antibot/edge/internal/challenge"
	"antibot/edge/internal/config"
	"antibot/internal/contract"
)

// kindCaptcha is the verifyChallenge kind of POST /__ab/c/captcha.
const kindCaptcha = "captcha"

// Interactive step reasons (event field interactive_reason, architecture 18.3).
const (
	interactiveEscalation = "escalation"
	interactiveLink       = "link"
)

// cdpSignal is the signal whose prior presence escalates a solved PoW to the interactive step.
const cdpSignal = "l3.auto.cdp"

// captchaCfg returns the org's CAPTCHA setting (provider "none" when unset, unreadable or AB_CAPTCHA_KEY is empty).
func (h *Handler) captchaCfg(ctx context.Context, orgID string) captcha.OrgConfig {
	return h.capStore.Get(ctx, orgID)
}

// verifyCapTicket is contract.VerifyCapTicket across the rotation window.
func (h *Handler) verifyCapTicket(ticket string, now time.Time) (contract.CapTicket, error) {
	var t contract.CapTicket
	var err error
	for _, k := range h.tokenKeys() {
		if t, err = contract.VerifyCapTicket(k, ticket, now); err == nil || errors.Is(err, contract.ErrTicketExpired) {
			return t, err
		}
	}
	return t, err
}

// issueCaptcha signs a captcha ticket and stores the snapshot (ab:cap:{cid}, 300 s). base is the restored/captured
// phase state whose Prior the challenge phase replays. It returns the page URL.
func (h *Handler) issueCaptcha(t *hit, base *contract.SensorSnapshot, dec *engine.Decision, from string, cfg captcha.OrgConfig, escBy string) (string, bool) {
	if base == nil || !cfg.Enabled() {
		return "", false
	}
	cid, _ := newCID()
	now := h.now()
	tk := contract.CapTicket{
		CID: cid, RID: t.rc.RequestID, LID: t.res.Link.ID, IPH: t.rc.IPHash,
		Exp: now.Add(contract.CaptchaTicketTTL).Unix(), Prov: cfg.Provider,
	}
	ticket, err := contract.SignCapTicket(h.cfg.TokenKey, tk)
	if err != nil {
		return "", false
	}
	fromState := from
	if fromState != contract.PowFromRequest {
		fromState = contract.PowFromSensor
	}
	cs := chalSnap{PowSnapshot: contract.PowSnapshot{
		SensorSnapshot: *base, Risk2: clampRisk(dec.Risk), LogOdds2: finite(dec.LogOdds), IssuedMs: now.UnixMilli(), From: fromState,
	}, Cap: true, EscBy: escBy}
	if !h.storeChalAt(t.r.Context(), contract.CapKey(cid), &cs, contract.CaptchaSnapshotTTL) {
		return "", false
	}
	t.capProv = cfg.Provider
	return contract.CaptchaPagePath + "?t=" + url.QueryEscape(ticket), true
}

// captchaBoot builds the page data block; the accessible alternative PoW ticket is issued fresh on every page load
// (it lives 120 s, the captcha ticket 300 s).
func (h *Handler) captchaBoot(t *hit, ticket string, cfg captcha.OrgConfig, base *contract.SensorSnapshot, risk, logOdds float64, from string) challenge.CaptchaBoot {
	b := challenge.CaptchaBoot{T: ticket, V: contract.CaptchaVerifyPath, Prov: cfg.Provider, Site: cfg.SiteKey}
	if h.challengeBundleNow() != nil && base != nil {
		bb := *base
		if alt, _, ok := h.issuePow(t, &bb, &engine.Decision{Risk: risk, LogOdds: logOdds}, from, true); ok {
			b.Alt = contract.PowPagePath + "?t=" + url.QueryEscape(alt)
		}
	}
	return b
}

func (h *Handler) writeCaptchaPage(w http.ResponseWriter, r *http.Request, b challenge.CaptchaBoot, hp string) {
	nonce := newNonce()
	hd := w.Header()
	hd.Set("Content-Type", "text/html; charset=utf-8")
	hd.Set("Cache-Control", "no-store")
	hd.Set("Content-Security-Policy", challenge.CaptchaCSP(nonce, b.Prov))
	hd.Set("Referrer-Policy", "no-referrer")
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("X-Robots-Tag", "noindex")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(challenge.CaptchaPage(nonce, b, hp)))
	}
}

// serveCaptchaDirect answers a request-phase CHALLENGE of a captcha link with the provider page. It returns false
// (nothing written) when the org has no usable provider (metric ab_captcha_fallback_total{reason="no_provider"}) or
// the ticket store is unavailable; the caller then continues with the PoW page.
func (h *Handler) serveCaptchaDirect(t *hit) bool {
	cfg := h.captchaCfg(t.r.Context(), t.res.Link.OrgID)
	if !cfg.Enabled() {
		h.metrics.captchaFallback.WithLabelValues("no_provider").Inc()
		return false
	}
	snap := h.buildSnapshot(t, h.now())
	u, ok := h.issueCaptcha(t, snap, t.dec, contract.PowFromRequest, cfg, "")
	if !ok {
		return false
	}
	ticket := ticketOf(u)
	b := h.captchaBoot(t, ticket, cfg, snap, t.dec.Risk, t.dec.LogOdds, contract.PowFromRequest)
	h.setDeviceCookie(t.w, t.devID)
	h.setDebug(t)
	h.writeCaptchaPage(t.w, t.r, b, h.anchors(t.rc.RequestID, t.rc.IPHash, t.res.Link.ID, true))
	h.finish(t, string(engine.ActionChallenge), contract.OutcomePow, "")
	return true
}

// ticketOf extracts the (unescaped) ticket from a page URL built by issueCaptcha.
func ticketOf(pageURL string) string {
	u, err := url.Parse(pageURL)
	if err != nil {
		return ""
	}
	return u.Query().Get("t")
}

// issueSensorChallenge issues the sensor-phase escalation step: the provider page for a captcha link whose org has a
// provider, else the PoW page. It returns the page URL and the event outcome.
func (h *Handler) issueSensorChallenge(t *hit, base *contract.SensorSnapshot, dec *engine.Decision) (loc, outcome string, ok bool) {
	if t.policy.ChallengeType == engine.ChallengeCaptcha {
		if cfg := h.captchaCfg(t.r.Context(), t.res.Link.OrgID); cfg.Enabled() {
			if u, ok := h.issueCaptcha(t, base, dec, contract.PowFromSensor, cfg, dec.EscalatedBy); ok {
				return u, contract.OutcomePow, true
			}
			return "", "", false
		}
		h.metrics.captchaFallback.WithLabelValues("no_provider").Inc()
	}
	ticket, _, ok := h.issuePow(t, base, dec, contract.PowFromSensor, false)
	if !ok {
		return "", "", false
	}
	return contract.PowPagePath + "?t=" + url.QueryEscape(ticket), contract.OutcomePow, true
}

// issueInteractive issues the interactive step after a solved PoW (architecture 18.2 point 2, 18.3): the provider
// page when the org has a provider and useForInteractive, else the built-in puzzle.
func (h *Handler) issueInteractive(t *hit, snap *chalSnap, dec *engine.Decision) (string, bool) {
	cfg := h.captchaCfg(t.r.Context(), t.res.Link.OrgID)
	if cfg.Enabled() && cfg.UseForInteractive {
		base := snap.SensorSnapshot
		return h.issueCaptcha(t, &base, dec, snap.From, cfg, snap.EscBy)
	}
	return h.issuePuzzle(t, snap, dec)
}

// interactiveReasonFor returns the signal that requires the interactive step after a solved PoW whose decision is
// ALLOW (architecture 18.3): the escalation signal of the sensor phase or a prior l3.auto.cdp with points.
func interactiveReasonFor(snap *chalSnap) string {
	if snap.EscBy != "" {
		return snap.EscBy
	}
	for _, p := range snap.Prior {
		if p.ID == cdpSignal && p.Score*p.Conf > 0 {
			return cdpSignal
		}
	}
	return ""
}

// captchaPageState verifies the ticket and reads (without consuming) the captcha snapshot.
func (h *Handler) captchaPageState(r *http.Request) (tk contract.CapTicket, cs *chalSnap, ok bool) {
	tk, err := h.verifyCapTicket(r.URL.Query().Get("t"), h.now())
	if err != nil {
		return tk, nil, false
	}
	ctx, cancel := context.WithTimeout(r.Context(), sensorRedisTimeout)
	defer cancel()
	raw, err := h.rdb.Get(ctx, contract.CapKey(tk.CID)).Bytes()
	if err != nil {
		if !errors.Is(err, redis.Nil) {
			h.log.Warn("captcha snapshot read failed", "err", err.Error())
		}
		return tk, nil, false
	}
	var s chalSnap
	if json.Unmarshal(raw, &s) != nil || !s.Cap {
		return tk, nil, false
	}
	return tk, &s, true
}

// serveCaptchaPage is GET /__ab/c/k?t=<captchaTicket>: it only checks the ticket (the snapshot is consumed by the
// verify call), so reloads work until expiry.
func (h *Handler) serveCaptchaPage(w http.ResponseWriter, r *http.Request) {
	if !getOnly(w, r) {
		return
	}
	tk, cs, ok := h.captchaPageState(r)
	if !ok {
		h.notFound(w)
		return
	}
	res, err := h.links.ResolveByID(r.Context(), tk.LID)
	if err != nil || res.Link.Status != contract.StatusActive {
		h.notFound(w)
		return
	}
	cfg := h.captchaCfg(r.Context(), res.Link.OrgID)
	if !cfg.Enabled() || cfg.Provider != tk.Prov {
		h.notFound(w)
		return
	}
	rc := h.newRequestContext(r)
	rc.RequestID = tk.RID
	t := &hit{w: w, r: r, rc: rc, res: res, host: config.NormalizeHost(r.Host), policy: h.policy(res.Link)}
	base := cs.SensorSnapshot
	b := h.captchaBoot(t, r.URL.Query().Get("t"), cfg, &base, cs.Risk2, cs.LogOdds2, cs.From)
	h.writeCaptchaPage(w, r, b, h.anchors(tk.RID, tk.IPH, tk.LID, true))
}

// serveCaptchaVerify is POST /__ab/c/captcha.
func (h *Handler) serveCaptchaVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	body := make([]byte, 0, 1024)
	buf := make([]byte, 4096)
	lr := http.MaxBytesReader(w, r.Body, contract.PowVerifyMaxBytes+1)
	for {
		n, err := lr.Read(buf)
		body = append(body, buf[:n]...)
		if err != nil {
			break
		}
	}
	if len(body) > contract.PowVerifyMaxBytes {
		h.metrics.captchaVerify.WithLabelValues("unknown", "too_large").Inc()
		writeU(w, resolveDecoy(nil, nil, h.cfg.DefaultDecoyURL))
		return
	}
	vb, ok := parseVerifyBody(body)
	if !ok {
		h.metrics.captchaVerify.WithLabelValues("unknown", "bad_request").Inc()
		writeU(w, resolveDecoy(nil, nil, h.cfg.DefaultDecoyURL))
		return
	}
	h.verifyChallenge(w, r, kindCaptcha, vb)
}

// captchaAttrs writes the captcha_* attrs of the challenge phase.
func captchaAttrs(attrs map[string]string, provider string, res captcha.Result) {
	attrs[l7challenge.AttrCaptchaStatus] = res.Status
	attrs[l7challenge.AttrCaptchaProvider] = provider
	if res.HasScore {
		attrs[l7challenge.AttrCaptchaScore] = trimFloat(res.Score)
	}
	if res.Status == captcha.StatusFailed && res.Reason == captcha.ReasonLowScore {
		attrs[l7challenge.AttrCaptchaReason] = l7challenge.CaptchaLowScore
	} else if res.Reason != "" {
		attrs[l7challenge.AttrCaptchaReason] = res.Reason
	}
}

func trimFloat(f float64) string { return strconv.FormatFloat(finite(f), 'f', 2, 64) }
