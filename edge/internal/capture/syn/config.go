// Package syn captures client TCP SYN packets on Linux (AF_PACKET) so the
// edge can fingerprint the client's TCP stack. See README.md.
package syn

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"antibot/decision/signal"
)

// SYNSource mirrors transport.SYNSource (architecture §8). Only the method
// set matters, so the transport package need not import this one.
type SYNSource interface {
	Lookup(remote netip.AddrPort) (*signal.TCPInfo, bool)
}

// Defaults.
const (
	DefaultPort     uint16        = 8443
	DefaultTTL      time.Duration = 10 * time.Second
	DefaultCapacity               = 32768
)

// Config configures a Capture.
type Config struct {
	// Enabled mirrors AB_TCP_FP_ENABLED. When false New returns an inert
	// Capture whose Lookup always misses.
	Enabled bool
	// Interface to listen on (e.g. "eth0"); empty means all interfaces.
	Interface string
	// Port is the destination TCP port to capture SYNs for.
	Port uint16
	// UntrustedCIDRs lists client ranges whose SYNs are known to be
	// rewritten (NAT, load balancer, proxy): Trusted=false for these.
	UntrustedCIDRs []netip.Prefix
	// TTL is how long a SYN stays available (default 10 s).
	TTL time.Duration
	// Capacity bounds memory: at most this many SYNs are retained; the
	// oldest is evicted first (default 32768, about 5 MB).
	Capacity int
	// Logger receives operational logs (never raw IPs). Optional.
	Logger *slog.Logger
}

func (c *Config) defaults() {
	if c.Port == 0 {
		c.Port = DefaultPort
	}
	if c.TTL <= 0 {
		c.TTL = DefaultTTL
	}
	if c.Capacity <= 0 {
		c.Capacity = DefaultCapacity
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
}

// ConfigFromEnv builds a Config from environment variables read via getenv
// (pass os.Getenv):
//
//	AB_TCP_FP_ENABLED         1/true to enable (default off)
//	AB_TCP_FP_IFACE           interface name (default: all)
//	AB_TCP_FP_PORT            destination port (default 8443)
//	AB_TCP_FP_UNTRUSTED_CIDRS comma-separated CIDRs whose SYNs are not trusted
func ConfigFromEnv(getenv func(string) string) (Config, error) {
	var c Config
	switch strings.ToLower(strings.TrimSpace(getenv("AB_TCP_FP_ENABLED"))) {
	case "1", "true", "yes", "on":
		c.Enabled = true
	}
	c.Interface = strings.TrimSpace(getenv("AB_TCP_FP_IFACE"))
	if p := strings.TrimSpace(getenv("AB_TCP_FP_PORT")); p != "" {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return c, fmt.Errorf("syn: invalid AB_TCP_FP_PORT %q", p)
		}
		c.Port = uint16(n)
	}
	for _, s := range strings.Split(getenv("AB_TCP_FP_UNTRUSTED_CIDRS"), ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return c, fmt.Errorf("syn: invalid CIDR %q: %w", s, err)
		}
		c.UntrustedCIDRs = append(c.UntrustedCIDRs, p.Masked())
	}
	return c, nil
}

// ErrUnsupported is returned by platform code when capture is unavailable.
var ErrUnsupported = errors.New("syn: TCP SYN capture is only supported on Linux")
