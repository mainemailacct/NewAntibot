package server

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"antibot/decision/pat"
	"antibot/decision/signal"
	"antibot/edge/internal/config"
	"antibot/internal/contract"
)

// Private Access Tokens (architecture 16.3). Only active when AB_PAT_ISSUERS is set: the sensor page then includes
// <img src="/__ab/s/pat?t=<ticket>"> and the sensor CSP gains `img-src 'self'`.

const patMaxAge = 300 // max-age advertised in WWW-Authenticate (seconds)

// patEnabled reports whether any PAT issuer is configured.
func (h *Handler) patEnabled() bool { return h.pat != nil }

// patImg returns the <img> markup of the sensor page ("" when PAT is off).
func (h *Handler) patImg(ticket string) string {
	if !h.patEnabled() {
		return ""
	}
	return `<img src="` + contract.PATPath + `?t=` + ticket + `" width="1" height="1" alt="" aria-hidden="true">`
}

// sensorCSP returns the sensor page CSP for nonce; with PAT on it additionally allows same-origin images.
func (h *Handler) sensorCSP(nonce string) string {
	csp := contract.SensorCSP(nonce)
	if h.patEnabled() {
		csp = "img-src 'self'; " + csp
	}
	return csp
}

// patChallenges are the TokenChallenges issued for a ticket: one per issuer, bound to the ticket through the
// redemption context and to this edge host through origin_info.
func (h *Handler) patChallenges(tid, host string) []pat.TokenChallenge {
	out := make([]pat.TokenChallenge, 0, len(h.pat.Issuers()))
	for _, iss := range h.pat.Issuers() {
		out = append(out, iss.Challenge(pat.RedemptionContext(tid), host))
	}
	return out
}

// servePAT handles GET /__ab/s/pat?t=<ticket>: 401 with one WWW-Authenticate: PrivateToken challenge per issuer;
// when the client retries with a valid Authorization: PrivateToken token, ab:pat:{tid} is set (TTL 90 s) and the
// next sensor collect carries attr pat=valid. Any other outcome answers a plain 200 so a client never loops.
func (h *Handler) servePAT(w http.ResponseWriter, r *http.Request) {
	if !h.patEnabled() || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
		h.notFound(w)
		return
	}
	tk, err := h.verifyTicket(r.URL.Query().Get("t"), h.now())
	if err != nil {
		h.metrics.patResult.WithLabelValues("bad_ticket").Inc()
		h.notFound(w)
		return
	}
	want := h.patChallenges(tk.TID, config.NormalizeHost(r.Host))
	hd := w.Header()
	hd.Set("Cache-Control", "no-store")
	hd.Set("X-Content-Type-Options", "nosniff")
	authz := r.Header.Get("Authorization")
	if authz == "" {
		for i, iss := range h.pat.Issuers() {
			hd.Add("WWW-Authenticate", pat.WWWAuthenticate(want[i], iss.SPKI, patMaxAge))
		}
		h.metrics.patResult.WithLabelValues("challenged").Inc()
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if _, err := h.pat.VerifyAuthorization(authz, want); err != nil {
		h.metrics.patResult.WithLabelValues("invalid").Inc()
	} else {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), sensorRedisTimeout)
		serr := h.rdb.Set(ctx, contract.PATKey(tk.TID), "1", contract.PATTTL).Err()
		cancel()
		if serr != nil {
			h.log.Warn("pat marker failed", "err", serr.Error())
			h.metrics.patResult.WithLabelValues("error").Inc()
		} else {
			h.metrics.patResult.WithLabelValues("valid").Inc()
		}
	}
	hd.Set("Content-Type", "image/gif")
	hd.Set("Content-Length", strconv.Itoa(len(pixelGIF)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(pixelGIF)
	}
}

// applyPAT sets attr pat=valid at collect when the ticket's marker exists (one Redis GET, only with PAT on).
func (h *Handler) applyPAT(ctx context.Context, attrs map[string]string, tid string) {
	if !h.patEnabled() || tid == "" {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if n, err := h.rdb.Exists(cctx, contract.PATKey(tid)).Result(); err == nil && n > 0 {
		attrs[signal.AttrPAT] = signal.PATValid
	}
}
