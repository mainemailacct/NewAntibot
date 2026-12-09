// Package enrich fills signal.RequestContext.Enrich (geo, ASN, ASN class,
// private flag, device) before collectors run.
package enrich

import (
	"context"

	lru "github.com/hashicorp/golang-lru/v2"

	"antibot/decision/ipintel"
	"antibot/decision/signal"
)

// Option configures New.
type Option func(*Enricher)

// WithUACacheSize sets the number of cached UA parses (default 8192).
func WithUACacheSize(n int) Option { return func(e *Enricher) { e.cacheSize = n } }

// Enricher implements signal.Enricher.
type Enricher struct {
	intel     *ipintel.Intel
	cache     *lru.Cache[string, signal.DeviceInfo]
	cacheSize int
}

// New returns an Enricher. intel may be nil (only Device is filled).
func New(intel *ipintel.Intel, opts ...Option) signal.Enricher {
	e := &Enricher{intel: intel, cacheSize: 8192}
	for _, o := range opts {
		o(e)
	}
	e.cache, _ = lru.New[string, signal.DeviceInfo](e.cacheSize)
	return e
}

// Enrich implements signal.Enricher. It never fails; the error return exists
// for interface compatibility.
func (e *Enricher) Enrich(_ context.Context, rc *signal.RequestContext) error {
	en := &rc.Enrich
	if e.intel != nil && rc.ClientIP.IsValid() {
		info := e.intel.Lookup(rc.ClientIP)
		en.IsPrivate = info.Private
		en.Country, en.Region, en.City, en.Timezone = info.Country, info.Region, info.City, info.Timezone
		en.ASN, en.ASOrg, en.ASNClass = info.ASN, info.ASOrg, info.Class
	} else if rc.ClientIP.IsValid() {
		en.IsPrivate = ipintel.IsPrivate(rc.ClientIP)
	}

	var chMobile, chPlatform string
	for i := range rc.Headers {
		h := &rc.Headers[i]
		switch len(h.Name) {
		case 16:
			if equalFold(h.Name, "sec-ch-ua-mobile") {
				chMobile = h.Value
			}
		case 18:
			if equalFold(h.Name, "sec-ch-ua-platform") {
				chPlatform = h.Value
			}
		}
	}
	ua := rc.UserAgent
	key := ua
	if chMobile != "" || chPlatform != "" {
		key = ua + "\x00" + chMobile + "\x00" + chPlatform
	}
	if d, ok := e.cache.Get(key); ok {
		en.Device = d
		return nil
	}
	d := parseUA(ua)
	applyClientHints(&d, chMobile, chPlatform)
	e.cache.Add(key, d)
	en.Device = d
	return nil
}

func equalFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		c := a[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != b[i] {
			return false
		}
	}
	return true
}
