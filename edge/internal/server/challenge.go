package server

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"

	"antibot/decision/engine"
	"antibot/edge/internal/config"
	"antibot/internal/contract"
)

// interstitial is the invisible challenge page. %NONCE% and %TOKEN% are
// replaced per request; the page loads no external resources.
const interstitial = `<!doctype html><html><head><meta charset="utf-8"><meta name="robots" content="noindex"><title>Redirecting</title></head><body><p>Redirecting&hellip;</p>%HP%<script nonce="%NONCE%">(function(){var t="%TOKEN%";var tz="";try{tz=Intl.DateTimeFormat().resolvedOptions().timeZone||""}catch(e){}` +
	`var b=JSON.stringify({t:t,q:location.search.slice(1),w:{iw:window.innerWidth,ih:window.innerHeight,tz:tz}});` +
	`fetch("/__ab/c/verify",{method:"POST",credentials:"same-origin",headers:{"content-type":"application/json"},body:b}).then(function(r){return r.json()}).then(function(j){if(j&&j.u){location.replace(j.u)}}).catch(function(){})})();</script></body></html>`

// challenge serves the interstitial. pow/interactive fall back to invisible in M1.
func (h *Handler) challenge(t *hit) {
	tok, _ := h.sig.newChallenge(t.rc.RequestID, t.res.Link.ID, t.rc.IPHash, h.now())
	var nb [16]byte
	_, _ = rand.Read(nb[:])
	nonce := b64.EncodeToString(nb[:])
	body := strings.NewReplacer("%NONCE%", nonce, "%TOKEN%", tok, "%HP%", h.anchors(t.rc.RequestID, t.rc.IPHash, t.res.Link.ID, false)).Replace(interstitial)
	hd := t.w.Header()
	hd.Set("Content-Type", "text/html; charset=utf-8")
	hd.Set("Cache-Control", "no-store")
	hd.Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	hd.Set("Referrer-Policy", "no-referrer")
	hd.Set("X-Content-Type-Options", "nosniff")
	h.setDeviceCookie(t.w, t.devID)
	h.setDebug(t)
	t.w.WriteHeader(http.StatusOK)
	if t.r.Method != http.MethodHead {
		_, _ = io.WriteString(t.w, body)
	}
	h.finish(t, string(engine.ActionChallenge), "challenge", "")
}

type verifyReq struct {
	T string `json:"t"`
	Q string `json:"q"`
	W *struct {
		IW int    `json:"iw"`
		IH int    `json:"ih"`
		TZ string `json:"tz"`
	} `json:"w"`
}

func writeU(w http.ResponseWriter, u string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]string{"u": u})
}

// serveVerifyM1 validates an M1 invisible-challenge token and answers {u: destination|decoy}.
// body is the already-read request body (the route dispatcher peeks at it to tell M1 from PoW).
func (h *Handler) serveVerifyM1(w http.ResponseWriter, r *http.Request, body []byte) {
	start := time.Now()
	rc := h.newRequestContext(r)
	devID := h.setAttrs(rc)
	t := &hit{w: w, r: r, rc: rc, start: start, host: config.NormalizeHost(r.Host), devID: devID}
	h.setDeviceCookie(w, devID)

	var req verifyReq
	if len(body) > 4096 {
		body = body[:4096]
	}
	_ = json.Unmarshal(body, &req)

	fail := func(reason string) {
		h.metrics.challengeCount.WithLabelValues(reason).Inc()
		var dom *contract.DomainConfig
		var link *contract.LinkConfig
		if t.res != nil {
			link, dom = t.res.Link, t.res.Domain
		}
		loc := h.decoyLocation(link, dom, rc.IPHash)
		writeU(w, loc)
		h.metrics.observeRequest("DECEIVE", "decoy", rc)
		ev := h.buildEvent(t, contract.EventTypeChallengeFail, string(engine.ActionDeceive), "decoy", loc)
		h.emit(ev)
		if h.ring != nil {
			h.ring.add(devEntry(t, ev))
		}
	}

	ct, ok := h.sig.openChallenge(req.T, rc.ReceivedAt)
	if !ok {
		fail("invalid_token")
		return
	}
	rc.LinkID = ct.LID
	rc.RequestID = ct.RID
	if ct.IPH != rc.IPHash {
		fail("ip_mismatch")
		return
	}
	res, err := h.links.ResolveByID(r.Context(), ct.LID)
	if err != nil {
		if !errors.Is(err, config.ErrNotFound) {
			h.log.Warn("challenge link lookup failed", "err", err.Error())
		}
		fail("link_unavailable")
		return
	}
	t.res, t.slug = res, res.Link.Slug
	l := res.Link
	rc.OrgID = l.OrgID
	t.policy = h.policy(l)
	if l.Status != contract.StatusActive || (l.ExpiresAt != nil && !h.now().Before(*l.ExpiresAt)) {
		fail("link_inactive")
		return
	}
	if req.W == nil || req.W.IW <= 0 || req.W.IH <= 0 {
		fail("no_window")
		return
	}
	// Single-use nonce. Redis errors fail closed (decoy) so replays can't slip through.
	ok2, err := h.rdb.SetNX(r.Context(), contract.ChallengeNonceKey(ct.N), "1", 300*time.Second).Result()
	if err != nil && !errors.Is(err, redis.Nil) {
		h.log.Warn("challenge nonce store failed", "err", err.Error())
		fail("nonce_error")
		return
	}
	if !ok2 {
		fail("replay")
		return
	}

	if h.enricher != nil {
		_ = h.enricher.Enrich(r.Context(), rc)
	}
	// Clearance cookie, bound to the client's ipHash.
	http.SetCookie(w, &http.Cookie{
		Name: clearanceCookie, Value: h.sig.newClearance(rc.IPHash, devID, "", h.now()), Path: "/",
		MaxAge: int(clearanceTTL / time.Second), HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
	})
	h.metrics.challengeCount.WithLabelValues("pass").Inc()

	var loc, outcome string
	switch {
	case geoViolation(l.GeoFence, rc.Enrich.Country):
		loc, outcome = h.fallbackOrDecoy(t), "geofenced"
	default:
		var dok bool
		loc, outcome, dok = h.destination(l, &rc.Enrich, req.Q)
		if !dok {
			loc, outcome = h.fallbackOrDecoy(t), "fallback"
		} else {
			h.countClick(l)
			loc = h.attachCID(t, loc)
		}
	}
	writeU(w, loc)
	h.metrics.observeRequest("ALLOW", outcome, rc)
	ev := h.buildEvent(t, contract.EventTypeChallengePass, string(engine.ActionAllow), outcome, loc)
	h.emit(ev)
	if h.ring != nil {
		h.ring.add(devEntry(t, ev))
	}
}
