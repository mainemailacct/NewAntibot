package server

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"

	"antibot/decision/engine"
	"antibot/decision/signal"
	"antibot/edge/internal/captcha"
	"antibot/edge/internal/challenge"
	"antibot/edge/internal/config"
	"antibot/internal/contract"
)

// Challenge kinds handled by verifyChallenge.
const (
	kindPow    = "pow"
	kindPuzzle = "puzzle"
	// algPuzzle marks a puzzle ticket (same signed format as a PoW ticket).
	algPuzzle = "puzzle"
)

// chalSnap is the JSON stored at ab:pow:{cid}: the contract PowSnapshot plus
// edge-local puzzle state. Alt marks an extra PoW round taken instead of a
// puzzle (a still-ambiguous result there fails open: no second puzzle).
type chalSnap struct {
	contract.PowSnapshot
	Alt       bool   `json:"alt,omitempty"`
	Puzzle    bool   `json:"puzzle,omitempty"`
	Offset    int    `json:"offset,omitempty"`
	PY        int    `json:"py,omitempty"`
	AltTicket string `json:"altTicket,omitempty"` // puzzle: the PoW ticket behind the accessible link
	// Cap marks a captcha snapshot (ab:cap:{cid}); EscBy is the sensor-phase escalation signal that led to the PoW
	// (architecture 18.3).
	Cap   bool   `json:"cap,omitempty"`
	EscBy string `json:"escBy,omitempty"`
}

// verifyBody is the PoW / puzzle verify request (architecture 16.3).
type verifyBody struct {
	V  int     `json:"v"`
	T  string  `json:"t"`
	N  string  `json:"n"`
	MS float64 `json:"ms"`
	H  float64 `json:"h"`
	X  *int    `json:"x"`
	HP string  `json:"hp"`
	// Token is the provider response token of POST /__ab/c/captcha (never logged or stored).
	Token string           `json:"token"`
	L6    *signal.Behavior `json:"l6"`
}

func parseVerifyBody(b []byte) (*verifyBody, bool) {
	var vb verifyBody
	if json.Unmarshal(b, &vb) != nil || vb.V != 1 {
		return nil, false
	}
	return &vb, true
}

func newCID() (cid string, seed []byte) {
	var c [16]byte
	seed = make([]byte, 16)
	_, _ = rand.Read(c[:])
	_, _ = rand.Read(seed)
	return b64.EncodeToString(c[:]), seed
}

// issuePow signs a ticket, stores the snapshot (ab:pow:{cid}, 120 s) and returns
// the ticket and the page boot data. base is the restored/captured phase state
// whose Prior the challenge phase replays.
func (h *Handler) issuePow(t *hit, base *contract.SensorSnapshot, dec *engine.Decision, from string, alt bool) (string, challenge.PowBoot, bool) {
	b := h.challengeBundleNow()
	if b == nil || base == nil {
		return "", challenge.PowBoot{}, false
	}
	alg, lo, hi := h.cfg.PowParams()
	th := engine.EffectiveThresholds(t.policy)
	bits := contract.PowBitsFor(dec.Risk, contract.PowThresholds{Challenge: th.Challenge, Bot: th.Bot}, lo, hi)
	cid, seed := newCID()
	now := h.now()
	tk := contract.PowTicket{
		CID: cid, RID: t.rc.RequestID, LID: t.res.Link.ID, IPH: t.rc.IPHash, Exp: now.Add(contract.PowTicketTTL).Unix(),
		Alg: alg, Bits: bits, Seed: b64.EncodeToString(seed),
	}
	ticket, err := contract.SignPowTicket(h.cfg.TokenKey, tk)
	if err != nil {
		return "", challenge.PowBoot{}, false
	}
	fromState := from
	if fromState != contract.PowFromRequest {
		fromState = contract.PowFromSensor
	}
	cs := chalSnap{PowSnapshot: contract.PowSnapshot{
		SensorSnapshot: *base, Risk2: clampRisk(dec.Risk), LogOdds2: finite(dec.LogOdds), IssuedMs: now.UnixMilli(), From: fromState,
	}, Alt: alt}
	if !alt {
		cs.EscBy = dec.EscalatedBy
	}
	if !h.storeChal(t.r.Context(), cid, &cs) {
		return "", challenge.PowBoot{}, false
	}
	h.metrics.powIssued.Inc()
	return ticket, h.powBoot(ticket, tk, from, b), true
}

func (h *Handler) storeChal(ctx context.Context, cid string, cs *chalSnap) bool {
	return h.storeChalAt(ctx, contract.PowKey(cid), cs, contract.PowSnapshotTTL)
}

func (h *Handler) storeChalAt(ctx context.Context, key string, cs *chalSnap, ttl time.Duration) bool {
	payload, err := json.Marshal(cs)
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, sensorRedisTimeout)
	defer cancel()
	if err := h.rdb.Set(ctx, key, payload, ttl).Err(); err != nil {
		h.log.Warn("pow snapshot store failed", "err", err.Error())
		return false
	}
	return true
}

func (h *Handler) powBoot(ticket string, tk contract.PowTicket, from string, b *sensorBundle) challenge.PowBoot {
	return challenge.PowBoot{
		T: ticket, Alg: tk.Alg, Bits: tk.Bits, Seed: tk.Seed, From: from, V: contract.PowVerifyPath,
		W: contract.ChallengePrefix + b.buildID + ".worker.js", WSRI: b.ch.workerSRI,
	}
}

// writeChallengePage writes a challenge HTML page with the exact challenge CSP.
func (h *Handler) writeChallengePage(w http.ResponseWriter, r *http.Request, status int, nonce string, render func(nonce string) string) {
	hd := w.Header()
	hd.Set("Content-Type", "text/html; charset=utf-8")
	hd.Set("Cache-Control", "no-store")
	hd.Set("Content-Security-Policy", contract.ChallengeCSP(nonce))
	hd.Set("Referrer-Policy", "no-referrer")
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("X-Robots-Tag", "noindex")
	if status == http.StatusServiceUnavailable {
		hd.Set("Retry-After", "60")
	}
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, render(nonce))
	}
}

func newNonce() string {
	var nb [16]byte
	_, _ = rand.Read(nb[:])
	return b64.EncodeToString(nb[:])
}

// servePowPageDirect serves the PoW page as the response of a request-phase
// CHALLENGE. It returns false (nothing written) when the ticket store is unavailable.
func (h *Handler) servePowPageDirect(t *hit, b *sensorBundle) bool {
	snap := h.buildSnapshot(t, h.now())
	ticket, boot, ok := h.issuePow(t, snap, t.dec, contract.PowFromRequest, false)
	if !ok {
		return false
	}
	h.setDeviceCookie(t.w, t.devID)
	h.setDebug(t)
	hp := h.anchors(t.rc.RequestID, t.rc.IPHash, t.res.Link.ID, true)
	h.writeChallengePage(t.w, t.r, http.StatusOK, newNonce(), func(n string) string {
		return challenge.PowPage(n, boot, contract.ChallengePrefix+b.buildID+".js", b.ch.sri, hp)
	})
	_ = ticket
	h.finish(t, string(engine.ActionChallenge), contract.OutcomePow, "")
	return true
}

// servePowPage is GET /__ab/c/p?t=<powTicket>: it only checks the ticket (the
// snapshot is consumed by the verify call), so reloads work until expiry.
func (h *Handler) servePowPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	ticket := r.URL.Query().Get("t")
	tk, err := h.verifyPowTicket(ticket, h.now())
	if err != nil || tk.Alg == algPuzzle {
		h.notFound(w)
		return
	}
	b := h.challengeBundleNow()
	if b == nil {
		h.writeChallengePage(w, r, http.StatusServiceUnavailable, newNonce(), challenge.UnavailablePage)
		return
	}
	hp := h.anchors(tk.RID, tk.IPH, tk.LID, true)
	h.writeChallengePage(w, r, http.StatusOK, newNonce(), func(n string) string {
		return challenge.PowPage(n, h.powBoot(ticket, tk, "", b), contract.ChallengePrefix+b.buildID+".js", b.ch.sri, hp)
	})
}

// restoreChallengeRC rebuilds the sensor-phase view for the challenge phase.
func (h *Handler) restoreChallengeRC(rc *signal.RequestContext, attrs map[string]string, snap *chalSnap, l *contract.LinkConfig) {
	rc.TLS, rc.TCP, rc.H2 = nil, nil, nil
	rc.Phase = signal.PhaseChallenge
	rc.Method, rc.Path = http.MethodGet, "/"+l.Slug
	if snap == nil {
		return
	}
	rc.Path, rc.RawQuery, rc.UserAgent = "/"+snap.Slug, snap.RawQuery, snap.UA
	rc.Headers = snapshotHeaders(&snap.SensorSnapshot)
	rc.Prior = priorSignals(snap.Prior)
	e := snap.Enrich
	rc.Enrich = signal.Enrichment{
		Country: e.Country, Region: e.Region, Timezone: e.Timezone, ASN: e.ASN,
		ASNClass: signal.ASNClass(e.ASNClass), IsPrivate: e.IsPrivate,
		Device: signal.DeviceInfo{
			Type: e.Device.Type, OS: e.Device.OS, OSVersion: e.Device.OSVersion, Browser: e.Device.Browser,
			BrowserVersion: e.Device.BrowserVersion, BrowserMajor: e.Device.BrowserMajor, InApp: e.Device.InApp,
		},
	}
	for k, v := range snap.Attrs {
		attrs[k] = v
	}
}

// verifyChallenge runs the challenge phase for a PoW or puzzle answer and writes {"u": url}.
func (h *Handler) verifyChallenge(w http.ResponseWriter, r *http.Request, kind string, vb *verifyBody) {
	start := time.Now()
	if kind == kindPow {
		defer func() { h.metrics.powVerifySecs.Observe(time.Since(start).Seconds()) }()
	}
	capProv := "unknown"
	count := func(res string) {
		switch kind {
		case kindPow:
			h.metrics.powResult.WithLabelValues(res).Inc()
		case kindCaptcha:
			h.metrics.captchaVerify.WithLabelValues(capProv, res).Inc()
		default:
			h.metrics.puzzleResult.WithLabelValues(res).Inc()
		}
	}
	anon := func(res string) { // unattributable: no ticket, no event
		count(res)
		writeU(w, resolveDecoy(nil, nil, h.cfg.DefaultDecoyURL))
	}
	if vb.T == "" || len(vb.T) > 2048 || vb.MS < 0 || vb.MS > 600_000 || math.IsNaN(vb.MS) || vb.H < 0 || math.IsNaN(vb.H) ||
		len(vb.HP) > 256 || len(vb.Token) > 4096 || !validBehavior(vb.L6) {
		anon("bad_request")
		return
	}
	var nonce uint64
	if kind == kindCaptcha {
		defer func() { h.metrics.captchaSecs.WithLabelValues(capProv).Observe(time.Since(start).Seconds()) }()
	} else if kind == kindPow {
		n, err := contract.ParsePowNonce(vb.N)
		if err != nil {
			anon("bad_request")
			return
		}
		nonce = n
	} else if vb.X == nil || *vb.X < 0 || *vb.X > challenge.PuzzleW {
		anon("bad_request")
		return
	}
	rc := h.newRequestContext(r)
	var tk contract.PowTicket
	var terr error
	if kind == kindCaptcha {
		var ct contract.CapTicket
		ct, terr = h.verifyCapTicket(vb.T, rc.ReceivedAt)
		tk = contract.PowTicket{CID: ct.CID, RID: ct.RID, LID: ct.LID, IPH: ct.IPH, Exp: ct.Exp}
		if terr == nil || errors.Is(terr, contract.ErrTicketExpired) {
			capProv = ct.Prov
		}
	} else {
		tk, terr = h.verifyPowTicket(vb.T, rc.ReceivedAt)
	}
	if terr != nil && !errors.Is(terr, contract.ErrTicketExpired) {
		anon("bad_ticket")
		return
	}
	if kind != kindCaptcha && (kind == kindPuzzle) != (tk.Alg == algPuzzle) {
		anon("bad_ticket")
		return
	}
	ctx := r.Context()
	t := &hit{w: w, r: r, rc: rc, start: start, host: config.NormalizeHost(r.Host), phase: contract.PhaseChallenge}
	rc.RequestID, rc.LinkID = tk.RID, tk.LID
	status, reason := signal.PowSolved, "ok"
	fail := func(why string) {
		if status != signal.PowFailed {
			status, reason = signal.PowFailed, why
		}
	}
	if terr != nil {
		fail("expired")
	}

	// Single-use snapshot (GETDEL): consumed even when the rest of the request is bad.
	var snap *chalSnap
	degraded := false
	rctx, cancel := context.WithTimeout(ctx, sensorRedisTimeout)
	snapKey := contract.PowKey(tk.CID)
	if kind == kindCaptcha {
		snapKey = contract.CapKey(tk.CID)
	}
	raw, gerr := h.rdb.GetDel(rctx, snapKey).Bytes()
	cancel()
	switch {
	case errors.Is(gerr, redis.Nil):
		fail("replay")
	case gerr != nil:
		h.log.Warn("pow snapshot read failed", "err", gerr.Error())
		degraded = true
	default:
		var s chalSnap
		if json.Unmarshal(raw, &s) != nil || s.RID != tk.RID || s.LinkID != tk.LID || s.Puzzle != (kind == kindPuzzle) || s.Cap != (kind == kindCaptcha) {
			fail("bad_snapshot")
		} else {
			snap = &s
			rc.OrgID = s.OrgID
		}
	}

	res, lerr := h.links.ResolveByID(ctx, tk.LID)
	if lerr != nil || res.Link.Status != contract.StatusActive || (res.Link.ExpiresAt != nil && !h.now().Before(*res.Link.ExpiresAt)) {
		if lerr != nil && !errors.Is(lerr, config.ErrNotFound) {
			h.log.Warn("challenge link lookup failed", "err", lerr.Error())
		}
		count("link_unavailable")
		var link *contract.LinkConfig
		var dom *contract.DomainConfig
		if lerr == nil {
			t.res, t.slug = res, res.Link.Slug
			link, dom = res.Link, res.Domain
		}
		loc := h.decoyLocation(link, dom, rc.IPHash)
		h.setDeviceCookie(w, h.sig.newDeviceID())
		h.finishEv(t, contract.EventTypeChallengeFail, string(engine.ActionDeceive), contract.OutcomeDecoy, loc)
		writeU(w, loc)
		return
	}
	t.res, t.slug = res, res.Link.Slug
	l := res.Link
	rc.OrgID = l.OrgID
	t.policy = h.policy(l)

	// Server-side timing: issue -> verify.
	issuedMs := tk.Exp*1000 - contract.PowTicketTTL.Milliseconds()
	if snap != nil && snap.IssuedMs > 0 {
		issuedMs = snap.IssuedMs
	}
	elapsed := max(0, rc.ReceivedAt.UnixMilli()-issuedMs)

	// The answer itself.
	capRes := captcha.Result{Status: captcha.StatusFailed, Reason: "ticket"}
	if kind == kindCaptcha && status == signal.PowSolved {
		cfg := h.captchaCfg(ctx, l.OrgID)
		if !cfg.Enabled() || cfg.Provider != capProv {
			capRes = captcha.Result{Status: captcha.StatusError, Reason: "provider_changed"} // the org changed provider meanwhile: fail open
		} else {
			capRes = h.capClient.Verify(ctx, cfg, vb.Token, t.host, tk.CID)
		}
		if capRes.Status == captcha.StatusFailed && capRes.Reason != captcha.ReasonLowScore {
			fail("captcha_" + capRes.Reason)
		}
	}
	if status == signal.PowSolved {
		switch kind {
		case kindCaptcha: // verified above
		case kindPow:
			seed, err := contract.DecodePowSeed(tk.Seed)
			if err != nil || len(seed) != 16 || tk.Bits < 0 || tk.Bits > 64 || !contract.PowCheckAlg(tk.Alg, seed, nonce, tk.Bits) {
				fail("wrong_nonce")
			}
		default:
			switch {
			case vb.HP != "":
				fail("honeypot")
			case snap == nil:
				fail("no_snapshot")
			case abs(*vb.X-snap.Offset) > challenge.Tolerance:
				fail("wrong_offset")
			}
		}
	}

	attrs := make(map[string]string, 20)
	h.restoreChallengeRC(rc, attrs, snap, l)
	devID := ""
	cookieOK := false
	if c, ok := rc.Cookies[deviceCookie]; ok && h.sig.validDeviceID(c) {
		devID, cookieOK = c, true
	} else if snap != nil && snap.Attrs["device_id"] != "" {
		devID = snap.Attrs["device_id"]
	} else {
		devID = h.sig.newDeviceID()
	}
	t.devID = devID
	attrs["device_id"] = devID
	attrs[signal.AttrCookiePersisted] = "0"
	if cookieOK {
		attrs[signal.AttrCookiePersisted] = "1"
	}
	attrs[signal.AttrIPChanged] = "0"
	if tk.IPH != rc.IPHash {
		attrs[signal.AttrIPChanged] = "1"
	}
	if attrs[signal.AttrKeyStatus] == "" {
		attrs[signal.AttrKeyStatus] = signal.KeyAbsent
	}
	if attrs[signal.AttrKeyStatus] == signal.KeyOK {
		t.kid = attrs[signal.AttrKid]
	}
	t.deviceHash = attrs[signal.AttrDeviceHash]
	if v, err := strconv.Atoi(attrs[signal.AttrVariant]); err == nil {
		t.variant = &v
	}
	elapsedS := strconv.FormatInt(elapsed, 10)
	if kind == kindCaptcha {
		captchaAttrs(attrs, capProv, capRes)
		t.capProv, t.capStatus = capProv, capRes.Status
	} else if kind == kindPow {
		attrs[signal.AttrPowStatus] = status
		attrs[signal.AttrPowBits] = strconv.Itoa(tk.Bits)
		attrs[signal.AttrPowAlg] = tk.Alg
		attrs[signal.AttrPowElapsedMs] = elapsedS
		attrs[signal.AttrPowClientMs] = strconv.FormatInt(int64(vb.MS), 10)
		t.powMS = uint32(min(elapsed, math.MaxUint32))
	} else {
		attrs[signal.AttrPuzzleStatus] = status
		attrs[signal.AttrPuzzleMs] = elapsedS
	}
	rc.Behavior = vb.L6
	rc.Attrs = attrs
	if kind == kindCaptcha {
		count(capRes.Status)
	} else {
		count(map[bool]string{true: "ok", false: reason}[status == signal.PowSolved])
	}

	dctx, dcancel := context.WithTimeout(ctx, h.sensorBud)
	dstart := time.Now()
	dec := h.eng.Decide(dctx, rc, t.policy)
	dcancel()
	h.metrics.decisionSecs.Observe(time.Since(dstart).Seconds())
	t.dec = &dec
	if snap != nil {
		for k, v := range snap.Features {
			if dec.Features != nil && v > dec.Features[k] {
				dec.Features[k] = v
			}
		}
	}
	if degraded {
		dec.Degraded = appendDegraded(dec.Degraded, "pow-snapshot")
	}

	forceDecoy := status == signal.PowFailed
	action := dec.Action
	verdict := VerdictUnknown
	var loc, outcome, evType string
	escalate := ""
	if !forceDecoy && kind == kindPow && snap != nil && !snap.Alt && !degraded {
		// The interactive step (architecture 16.1 step 3, 18.2, 18.3): an ambiguous result of an interactive link, or a solved
		// PoW after automation was detected (escalation floor or l3.auto.cdp), in strict/balanced mode. "Would be ALLOW" includes
		// a still-ambiguous CHALLENGE, which the fail-open below turns into ALLOW.
		reasonSig, why := "", ""
		switch {
		case action == engine.ActionChallenge && h.ladderFor(t.policy).Challenge == contract.StepPuzzle:
			why = interactiveLink
		case (action == engine.ActionAllow || action == engine.ActionChallenge) && h.cfg.Captcha.EscalateInteractive && t.policy.Mode != engine.ModePermissive:
			if reasonSig = interactiveReasonFor(snap); reasonSig != "" {
				why = interactiveEscalation
			}
		}
		if why != "" {
			if u, ok := h.issueInteractive(t, snap, &dec); ok {
				escalate, t.interReason = u, why
				if reasonSig != "" {
					dec.Reasons = prependReason(dec.Reasons, "interactive step required: "+reasonSig)
				}
			} else {
				dec.Degraded = appendDegraded(dec.Degraded, "challenge")
			}
		}
	}
	switch {
	case escalate != "":
		loc, outcome, evType = escalate, contract.OutcomePuzzle, contract.EventTypeDecision
	case !forceDecoy && (action == engine.ActionAllow || action == engine.ActionWhitelist || action == engine.ActionChallenge):
		evType = contract.EventTypeChallengePass
		if action == engine.ActionAllow {
			verdict = VerdictHuman
		}
		if action != engine.ActionWhitelist {
			action = engine.ActionAllow // still ambiguous after the cost was paid: fail open (FP guardrail)
		}
		rawQuery := ""
		if snap != nil {
			rawQuery = snap.RawQuery
		}
		enr := rc.Enrich
		loc, outcome, _ = h.sensorDestination(t, l, &enr, rawQuery)
		http.SetCookie(w, &http.Cookie{
			Name: clearanceCookie, Value: h.sig.newClearance(rc.IPHash, devID, t.deviceHash, h.now()), Path: "/",
			MaxAge: int(clearanceTTL / time.Second), HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
		})
	default:
		evType, outcome, verdict = contract.EventTypeChallengeFail, contract.OutcomeDecoy, VerdictBot
		if action != engine.ActionDeceive && action != engine.ActionBlock {
			action = engine.ActionDeceive
		}
		loc = h.decoyLocation(l, res.Domain, rc.IPHash)
		if isNotFoundAction(t.policy) { // bot action notfound: back to the link's own URL, which now answers 404
			action, outcome, loc = engine.ActionBlock, contract.OutcomeBot404, nfPublicURL(r, l.Slug, rc.RawQuery)
			h.setNFMarker(l.ID, rc.IPHash)
		}
		if dec.Risk >= 90 {
			h.flag(rc, &dec, t.deviceHash)
		}
	}
	h.setDeviceCookie(w, devID)
	if escalate != "" {
		action = engine.ActionChallenge
	}
	h.finishEv(t, evType, string(action), outcome, loc)
	h.observeKey(t, verdict)
	writeU(w, loc)
}

func abs(a int) int {
	if a < 0 {
		return -a
	}
	return a
}

// prependReason puts a reason first (at most three are kept, like the engine's escalation reason).
func prependReason(r []string, v string) []string {
	if len(r) >= 3 {
		r = r[:2]
	}
	return append([]string{v}, r...)
}
