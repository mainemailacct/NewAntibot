package config

import "fmt"

// loadQUICCapture reads AB_QUIC_CAPTURE into h: "1" (default) keeps QUIC Initial capture, "0" turns it
// off (HTTP/3 on the bare UDP socket, l1.quic.* signals silent). Anything else is appended to errs.
func loadQUICCapture(get func(k, def string) string, h *HTTP3Config, errs *[]error) {
	switch v := get("AB_QUIC_CAPTURE", "1"); v {
	case "1":
		h.NoQUICCapture = false
	case "0":
		h.NoQUICCapture = true
	default:
		*errs = append(*errs, fmt.Errorf("AB_QUIC_CAPTURE must be 0 or 1, got %q", v))
	}
}
