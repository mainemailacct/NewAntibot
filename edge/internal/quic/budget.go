package quic

import (
	"net/netip"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
)

// Capture budget (T-056, M4 fix list 10). Decrypting a client Initial costs about 12 microseconds, and a spoofed
// source can send them for free, so capture of NEW connections is rate limited per source and globally. When a
// limit is hit the datagram is simply not inspected: the QUIC handshake itself is never affected, the connection just
// has no fingerprint (and l1.quic.* signals stay silent for it).
const (
	// DefaultSourceRate and DefaultSourceBurst bound new captured connections per source address (IPv6: per /64) per second.
	DefaultSourceRate  = 10.0
	DefaultSourceBurst = 20.0
	// DefaultGlobalRate and DefaultGlobalBurst bound new captured connections across all sources (about 6 % of a core).
	DefaultGlobalRate  = 5000.0
	DefaultGlobalBurst = 10000.0
	// budgetSources is the number of sources whose bucket is remembered (LRU).
	budgetSources = 8192
)

type bucket struct {
	tokens float64
	last   time.Time
}

// take refills the bucket for the elapsed time and removes one token; it reports whether one was available.
func (b *bucket) take(now time.Time, rate, burst float64) bool {
	if el := now.Sub(b.last).Seconds(); el > 0 {
		b.tokens += el * rate
		if b.tokens > burst {
			b.tokens = burst
		}
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// budget is a per-source plus global token bucket. It is used under Store.mu.
type budget struct {
	srcRate, srcBurst float64
	glbRate, glbBurst float64
	global            bucket
	src               *lru.Cache[netip.Addr, *bucket]
}

func newBudget() *budget {
	c, _ := lru.New[netip.Addr, *bucket](budgetSources)
	return &budget{
		srcRate: DefaultSourceRate, srcBurst: DefaultSourceBurst,
		glbRate: DefaultGlobalRate, glbBurst: DefaultGlobalBurst,
		global: bucket{tokens: DefaultGlobalBurst}, src: c,
	}
}

// sourceKey maps an address to its bucket key: IPv4 as is, IPv6 truncated to the /64.
func sourceKey(a netip.Addr) netip.Addr {
	a = a.Unmap()
	if a.Is6() {
		if p, err := a.Prefix(64); err == nil {
			return p.Addr()
		}
	}
	return a
}

// allow reports whether one more connection from addr may be captured now. The per-source bucket is charged first so
// that a single noisy source cannot drain the global budget.
func (b *budget) allow(addr netip.Addr, now time.Time) bool {
	k := sourceKey(addr)
	sb, ok := b.src.Get(k)
	if !ok {
		sb = &bucket{tokens: b.srcBurst, last: now}
		b.src.Add(k, sb)
	}
	if !sb.take(now, b.srcRate, b.srcBurst) {
		return false
	}
	return b.global.take(now, b.glbRate, b.glbBurst)
}
