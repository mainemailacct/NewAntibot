package server

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"antibot/decision/engine"
	"antibot/internal/contract"
)

// Bot action "notfound" (architecture 18.1): bots see the same 404 an unknown slug gets.

// isNotFoundAction reports whether the policy answers bots with a 404.
func isNotFoundAction(p engine.Policy) bool { return p.BotAction == engine.BotActionNotFound }

// botNotFound answers the request phase with the byte-identical unknown-slug 404 (no device cookie, no debug header).
func (h *Handler) botNotFound(t *hit) {
	h.finish(t, string(engine.ActionBlock), contract.OutcomeBot404, "")
	h.notFound(t.w)
}

// nfPublicURL is the link's own public URL (query included) a later-phase bot verdict is sent back to.
func nfPublicURL(r *http.Request, slug, rawQuery string) string {
	u := url.URL{Scheme: "https", Host: r.Host, Path: "/" + slug, RawQuery: rawQuery}
	return u.String()
}

// setNFMarker records the 404 marker for linkID/ipHash. A Redis error only means no marker.
func (h *Handler) setNFMarker(linkID, ipHash string) {
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := h.rdb.Set(ctx, contract.NotFoundMarkerKey(linkID, ipHash), "1", contract.NotFoundMarkerTTL).Err(); err != nil {
		h.log.Warn("404 marker failed", "err", err.Error())
	}
}

// hasNFMarker reports whether an earlier bot verdict marked this link/ip (Redis errors = no marker).
func (h *Handler) hasNFMarker(ctx context.Context, linkID, ipHash string) bool {
	cctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	n, err := h.rdb.Exists(cctx, contract.NotFoundMarkerKey(linkID, ipHash)).Result()
	return err == nil && n > 0
}
