package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"

	"github.com/redis/go-redis/v9"

	"antibot/decision/engine"
	"antibot/edge/internal/challenge"
	"antibot/internal/contract"
)

// puzzleHPName is the honeypot input name (the client posts its value as "hp").
const puzzleHPName = "website"

// issuePuzzle stores the puzzle state (random gap offset) plus an accessible
// alternative PoW round and returns the puzzle page URL. base is the challenge
// snapshot whose Prior (sensor-phase signals) the puzzle phase replays.
func (h *Handler) issuePuzzle(t *hit, from *chalSnap, dec *engine.Decision) (string, bool) {
	if h.challengeBundleNow() == nil {
		return "", false
	}
	base := from.SensorSnapshot
	altTicket, _, ok := h.issuePow(t, &base, dec, from.From, true)
	if !ok {
		return "", false
	}
	cid, seed := newCID()
	gx, gy := challenge.Geometry(seed)
	tk := contract.PowTicket{
		CID: cid, RID: t.rc.RequestID, LID: t.res.Link.ID, IPH: t.rc.IPHash,
		Exp: h.now().Add(contract.PowTicketTTL).Unix(), Alg: algPuzzle, Seed: b64.EncodeToString(seed),
	}
	ticket, err := contract.SignPowTicket(h.cfg.TokenKey, tk)
	if err != nil {
		return "", false
	}
	cs := chalSnap{PowSnapshot: contract.PowSnapshot{
		SensorSnapshot: base, Risk2: clampRisk(dec.Risk), LogOdds2: finite(dec.LogOdds), IssuedMs: h.now().UnixMilli(), From: from.From,
	}, Puzzle: true, Offset: gx, PY: gy, AltTicket: altTicket}
	if !h.storeChal(t.r.Context(), cid, &cs) {
		return "", false
	}
	h.metrics.puzzleIssued.Inc()
	return contract.PuzzlePagePath + "?t=" + url.QueryEscape(ticket), true
}

// puzzleState verifies the ticket and reads (without consuming) the puzzle snapshot.
func (h *Handler) puzzleState(r *http.Request) (tk contract.PowTicket, cs *chalSnap, ok bool) {
	tk, err := h.verifyPowTicket(r.URL.Query().Get("t"), h.now())
	if err != nil || tk.Alg != algPuzzle {
		return tk, nil, false
	}
	ctx, cancel := context.WithTimeout(r.Context(), sensorRedisTimeout)
	defer cancel()
	raw, err := h.rdb.Get(ctx, contract.PowKey(tk.CID)).Bytes()
	if err != nil {
		if !errors.Is(err, redis.Nil) {
			h.log.Warn("puzzle snapshot read failed", "err", err.Error())
		}
		return tk, nil, false
	}
	var s chalSnap
	if json.Unmarshal(raw, &s) != nil || !s.Puzzle {
		return tk, nil, false
	}
	return tk, &s, true
}

func getOnly(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return false
	}
	return true
}

// servePuzzlePage is GET /__ab/c/z?t=.
func (h *Handler) servePuzzlePage(w http.ResponseWriter, r *http.Request) {
	if !getOnly(w, r) {
		return
	}
	tk, cs, ok := h.puzzleState(r)
	if !ok {
		h.notFound(w)
		return
	}
	b := h.challengeBundleNow()
	if b == nil {
		h.writeChallengePage(w, r, http.StatusServiceUnavailable, newNonce(), challenge.UnavailablePage)
		return
	}
	ticket := r.URL.Query().Get("t")
	q := "?t=" + url.QueryEscape(ticket)
	boot := challenge.PuzzleBoot{
		T: ticket, V: contract.PuzzleVerifyPath, Img: contract.PuzzleImagePath + q, Piece: contract.PuzzleImagePath + q + "&p=1",
		W: challenge.PuzzleW, H: challenge.PuzzleH, PW: challenge.PieceSize, PY: cs.PY, Max: challenge.PuzzleMaxX,
		Alt: contract.PowPagePath + "?t=" + url.QueryEscape(cs.AltTicket), HP: puzzleHPName,
	}
	hp := h.anchors(tk.RID, tk.IPH, tk.LID, true)
	h.writeChallengePage(w, r, http.StatusOK, newNonce(), func(n string) string {
		return challenge.PuzzlePage(n, boot, contract.ChallengePrefix+b.buildID+".js", b.ch.sri, hp)
	})
}

// servePuzzleImage is GET /__ab/c/z.png?t=[&p=1] (background with the gap, or the piece).
func (h *Handler) servePuzzleImage(w http.ResponseWriter, r *http.Request) {
	if !getOnly(w, r) {
		return
	}
	tk, _, ok := h.puzzleState(r)
	if !ok {
		h.notFound(w)
		return
	}
	seed, err := contract.DecodePowSeed(tk.Seed)
	if err != nil {
		h.notFound(w)
		return
	}
	img := challenge.BackgroundPNG(seed)
	if r.URL.Query().Get("p") == "1" {
		img = challenge.PiecePNG(seed)
	}
	hd := w.Header()
	hd.Set("Content-Type", "image/png")
	hd.Set("Cache-Control", "no-store")
	hd.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(img)
	}
}

// servePuzzleVerify is POST /__ab/c/puzzle.
func (h *Handler) servePuzzleVerify(w http.ResponseWriter, r *http.Request) {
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
		h.metrics.puzzleResult.WithLabelValues("too_large").Inc()
		writeU(w, resolveDecoy(nil, nil, h.cfg.DefaultDecoyURL))
		return
	}
	vb, ok := parseVerifyBody(body)
	if !ok {
		h.metrics.puzzleResult.WithLabelValues("bad_request").Inc()
		writeU(w, resolveDecoy(nil, nil, h.cfg.DefaultDecoyURL))
		return
	}
	h.verifyChallenge(w, r, kindPuzzle, vb)
}
