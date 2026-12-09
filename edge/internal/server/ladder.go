package server

import (
	"io"
	"net/http"
	"strings"

	"antibot/decision/engine"
	"antibot/internal/contract"
)

// ladderFor resolves the link's escalation ladder (architecture 16.1).
func (h *Handler) ladderFor(p engine.Policy) contract.ChallengeLadder {
	return contract.ResolveChallengeLadder(string(p.Mode), string(p.ChallengeType), h.cfg.InteractiveEnabled)
}

// challengeBundleNow returns the loaded bundle when it carries the challenge entry.
func (h *Handler) challengeBundleNow() *sensorBundle {
	if b := h.bundle.current(); b != nil && b.ch != nil {
		return b
	}
	return nil
}

// requestChallenge handles a request-phase CHALLENGE that did not get a sensor
// page (sensor off or unavailable): the ladder's Request step decides between
// the PoW page and the M1 invisible interstitial. Without a challenge bundle
// the PoW step degrades to the M1 interstitial (fail-open, Degraded "challenge").
func (h *Handler) requestChallenge(t *hit) {
	if h.ladderFor(t.policy).Request == contract.StepPow {
		if t.policy.ChallengeType == engine.ChallengeCaptcha && h.serveCaptchaDirect(t) {
			return
		}
		if b := h.challengeBundleNow(); b != nil && h.servePowPageDirect(t, b) {
			return
		}
		t.dec.Degraded = appendDegraded(t.dec.Degraded, "challenge")
	}
	h.challenge(t)
}

func appendDegraded(d []string, v string) []string {
	for _, x := range d {
		if x == v {
			return d
		}
	}
	out := make([]string, 0, len(d)+1)
	out = append(out, d...)
	return append(out, v)
}

// serveChallengeRoute dispatches everything under /__ab/c/.
func (h *Handler) serveChallengeRoute(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case contract.PowVerifyPath:
		h.serveChallengeVerify(w, r)
	case contract.PowPagePath:
		h.servePowPage(w, r)
	case contract.PuzzlePagePath:
		h.servePuzzlePage(w, r)
	case contract.PuzzleImagePath:
		h.servePuzzleImage(w, r)
	case contract.PuzzleVerifyPath:
		h.servePuzzleVerify(w, r)
	case contract.CaptchaPagePath:
		h.serveCaptchaPage(w, r)
	case contract.CaptchaVerifyPath:
		h.serveCaptchaVerify(w, r)
	default:
		h.serveChallengeAsset(w, r)
	}
}

// serveChallengeAsset serves /__ab/c/{buildId}.js and .worker.js from the manifest.
func (h *Handler) serveChallengeAsset(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, contract.ChallengePrefix)
	b := h.bundle.current()
	if (r.Method != http.MethodGet && r.Method != http.MethodHead) || b == nil || b.ch == nil {
		h.notFound(w)
		return
	}
	js, etag, worker := b.ch.js, b.ch.etag, false
	switch name {
	case b.buildID + ".js":
	case b.buildID + ".worker.js":
		js, etag, worker = b.ch.worker, b.ch.workerETag, true
	default:
		h.notFound(w)
		return
	}
	hd := w.Header()
	hd.Set("ETag", etag)
	hd.Set("Cache-Control", "no-cache")
	hd.Set("X-Content-Type-Options", "nosniff")
	if worker {
		hd.Set("Content-Security-Policy", contract.ChallengeWorkerCSP)
	}
	if etagMatches(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	hd.Set("Content-Type", "text/javascript; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(js)
	}
}

// serveChallengeVerify is POST /__ab/c/verify. A body with "v":1 is a PoW
// verification (architecture 16.3); anything else is the M1 invisible token.
func (h *Handler) serveChallengeVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, contract.PowVerifyMaxBytes+1))
	if err != nil || len(body) > contract.PowVerifyMaxBytes {
		h.metrics.powResult.WithLabelValues("too_large").Inc()
		writeU(w, resolveDecoy(nil, nil, h.cfg.DefaultDecoyURL))
		return
	}
	if vb, ok := parseVerifyBody(body); ok {
		h.verifyChallenge(w, r, kindPow, vb)
		return
	}
	h.serveVerifyM1(w, r, body)
}
