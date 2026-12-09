package config

import (
	"fmt"
	"strconv"
)

// HTTP3Config configures the HTTP/3 listener (architecture 17.1).
type HTTP3Config struct {
	Enabled bool // AB_HTTP3_ENABLED (default 1)
	// AltPort is the public port advertised in Alt-Svc (AB_HTTP3_ALT_PORT); 0 means the HTTPS listen port.
	AltPort int
	// NoQUICCapture is true when AB_QUIC_CAPTURE=0: no QUIC Initial capture (zero value = capture on).
	NoQUICCapture bool
}

func loadHTTP3(get func(k, def string) string, errs *[]error) HTTP3Config {
	c := HTTP3Config{Enabled: truthy(get("AB_HTTP3_ENABLED", "1"))}
	if v := get("AB_HTTP3_ALT_PORT", ""); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 65535 {
			*errs = append(*errs, fmt.Errorf("AB_HTTP3_ALT_PORT must be a port number, got %q", v))
		} else {
			c.AltPort = n
		}
	}
	return c
}
