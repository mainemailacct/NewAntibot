package server

import (
	"net/http"
	"net/netip"
	"strings"
)

// serveAsIP implements GET /__ab/dev/as-ip?ip=<ip>&next=<path> (architecture
// 15.13): it sets the __ab_test_ip cookie, which the edge treats like the
// X-AB-Test-Client-IP header, and redirects to a same-origin path. ?clear=1
// removes the cookie. Refused (404) unless AB_ENV=dev and AB_DEV_TRUST_TEST_HEADERS=1.
func (h *Handler) serveAsIP(w http.ResponseWriter, r *http.Request) {
	if !(h.cfg.IsDev() && h.cfg.DevTrustTestHeaders) {
		h.notFound(w)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	next := safeNext(q.Get("next"))
	c := &http.Cookie{Name: testIPCookie, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode}
	if q.Get("clear") == "1" {
		c.MaxAge = -1
	} else {
		a, err := netip.ParseAddr(strings.TrimSpace(q.Get("ip")))
		if err != nil {
			http.Error(w, "invalid ip", http.StatusBadRequest)
			return
		}
		c.Value = a.Unmap().String() // session cookie: no Max-Age/Expires
	}
	http.SetCookie(w, c)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Location", next)
	w.WriteHeader(http.StatusFound)
}

// safeNext returns next when it is a same-origin absolute path, else "/".
func safeNext(next string) string {
	if next == "" || next[0] != '/' || strings.HasPrefix(next, "//") || strings.ContainsAny(next, "\\\r\n\t") {
		return "/"
	}
	return next
}
