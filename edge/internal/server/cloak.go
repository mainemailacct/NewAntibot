package server

import (
	"net/http"
	"os"

	"antibot/decision/engine"
	"antibot/decision/signal"
	"antibot/internal/contract"
)

// Cloaking (opt-in): verified crawlers and link-preview bots (Googlebot, Slackbot,
// Safe Browsing, ...) are answered with a different page than a human sees. With no
// cloaking HTML configured the page is the byte-identical unknown-slug 404; with
// AB_CLOAK_HTML / AB_CLOAK_HTML_FILE set it is that HTML at status 200.

// loadCloakHTML resolves the cloaking page at startup. AB_CLOAK_HTML_FILE wins when the
// file is readable; otherwise the inline AB_CLOAK_HTML is used as-is. Both empty = "".
func loadCloakHTML(inline, file string) string {
	if file != "" {
		if b, err := os.ReadFile(file); err == nil {
			return string(b)
		}
	}
	return inline
}

// cloakVerified answers a verified-agent decision with the cloaking page and returns
// true when it wrote the response. Humans (Category != verified_agent) and uncloaked
// bots fall through to their normal action.
func (h *Handler) cloakVerified(t *hit) bool {
	dec := t.dec
	if !h.cfg.CloakVerifiedAgents || dec == nil || dec.Category != signal.CatVerifiedAgent {
		return false
	}
	h.finish(t, string(engine.ActionBlock), contract.OutcomeCloaked, "")
	h.cloakPage(t.w)
	return true
}

// cloakPage writes the cloaking response: the set HTML page when configured (200),
// otherwise the byte-identical unknown-slug 404.
func (h *Handler) cloakPage(w http.ResponseWriter) {
	if h.cloakHTML != "" {
		hd := w.Header()
		hd.Set("Content-Type", "text/html; charset=utf-8")
		hd.Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(h.cloakHTML))
		return
	}
	h.notFound(w)
}
