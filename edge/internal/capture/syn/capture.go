package syn

import (
	"net/netip"
	"sync/atomic"
	"time"

	"antibot/decision/fingerprint/tcpfp"
	"antibot/decision/signal"
)

// Stats are cumulative capture counters.
type Stats struct {
	Captured uint64 // SYNs stored
	Invalid  uint64 // packets the kernel delivered that did not parse as a bare SYN
	Dropped  uint64 // SYNs too large to store
	Stored   int    // entries currently indexed
}

// Capture records client SYNs and serves them via Lookup. The zero value is
// not usable; call New. A Capture whose capture loop is not running (feature
// disabled, unsupported OS) is inert: Lookup returns (nil, false).
type Capture struct {
	cfg  Config
	st   *store
	now  func() time.Time
	live bool // a capture loop is attached

	captured, invalid, dropped atomic.Uint64

	plat platform // OS-specific state (capture_linux.go / capture_other.go)
}

var _ SYNSource = (*Capture)(nil)

// Lookup returns the SYN observed for the connection from remote, if it was
// captured within the TTL. The returned TCPInfo is a private copy; Trusted is
// false when the client address is inside Config.UntrustedCIDRs.
func (c *Capture) Lookup(remote netip.AddrPort) (*signal.TCPInfo, bool) {
	if c == nil || !c.live || !remote.IsValid() {
		return nil, false
	}
	key := netip.AddrPortFrom(remote.Addr().Unmap().WithZone(""), remote.Port())
	raw, trusted, ok := c.st.get(key, c.now().UnixNano())
	if !ok {
		return nil, false
	}
	return &signal.TCPInfo{RawSYN: raw, Trusted: trusted}, true
}

// Stats returns a snapshot of the counters.
func (c *Capture) Stats() Stats {
	if c == nil {
		return Stats{}
	}
	st := Stats{Captured: c.captured.Load(), Invalid: c.invalid.Load(), Dropped: c.dropped.Load()}
	if c.st != nil {
		st.Stored = c.st.len()
	}
	return st
}

// ingest validates a packet delivered by the kernel (network header first)
// and stores it. Safe for concurrent use. It never panics on bad input.
func (c *Capture) ingest(pkt []byte) {
	s, err := tcpfp.ParseSYN(pkt)
	if err != nil || s.DstPort != c.cfg.Port || s.TotLen > len(pkt) {
		c.invalid.Add(1)
		return
	}
	key := netip.AddrPortFrom(s.Src.Unmap(), s.SrcPort)
	if !c.st.put(key, pkt[:s.TotLen], !c.untrusted(s.Src), c.now().UnixNano()) {
		c.dropped.Add(1)
		return
	}
	c.captured.Add(1)
}

func (c *Capture) untrusted(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range c.cfg.UntrustedCIDRs {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func newCapture(cfg Config) *Capture {
	cfg.defaults()
	return &Capture{
		cfg: cfg,
		st:  newStore(cfg.Capacity, cfg.TTL.Nanoseconds()),
		now: time.Now,
	}
}
