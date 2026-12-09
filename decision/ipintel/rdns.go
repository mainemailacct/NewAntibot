package ipintel

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/golang-lru/v2/expirable"
)

// Resolver is the subset of net.Resolver used by the rDNS verifier; tests
// inject a fake.
type Resolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
}

type rdnsKey struct {
	agent string
	ip    netip.Addr
}

// RDNSVerifier performs forward-confirmed reverse DNS checks asynchronously.
// Check never blocks: on a cache miss it schedules a background lookup and
// returns known=false; later calls see the cached result.
type RDNSVerifier struct {
	resolver Resolver
	cache    *expirable.LRU[rdnsKey, bool]
	failTTL  time.Duration
	timeout  time.Duration

	mu       sync.Mutex
	inflight map[rdnsKey]struct{}
	sem      chan struct{}
	wg       sync.WaitGroup
}

// RDNSOptions tunes the verifier. Zero values select sensible defaults.
type RDNSOptions struct {
	Resolver    Resolver      // default net.DefaultResolver
	Size        int           // LRU entries, default 10000
	TTL         time.Duration // cache TTL for definitive answers, default 24h
	ErrorTTL    time.Duration // TTL for lookup errors, default 5m
	Timeout     time.Duration // per-lookup timeout, default 3s
	Concurrency int           // max concurrent lookups, default 16
}

// NewRDNSVerifier builds a verifier.
func NewRDNSVerifier(o RDNSOptions) *RDNSVerifier {
	if o.Resolver == nil {
		o.Resolver = net.DefaultResolver
	}
	if o.Size <= 0 {
		o.Size = 10000
	}
	if o.TTL <= 0 {
		o.TTL = 24 * time.Hour
	}
	if o.ErrorTTL <= 0 {
		o.ErrorTTL = 5 * time.Minute
	}
	if o.Timeout <= 0 {
		o.Timeout = 3 * time.Second
	}
	if o.Concurrency <= 0 {
		o.Concurrency = 16
	}
	return &RDNSVerifier{
		resolver: o.Resolver,
		cache:    expirable.NewLRU[rdnsKey, bool](o.Size, nil, o.TTL),
		failTTL:  o.ErrorTTL,
		timeout:  o.Timeout,
		inflight: make(map[rdnsKey]struct{}),
		sem:      make(chan struct{}, o.Concurrency),
	}
}

// Check returns the cached verification result for (agent, ip). When the
// result is not cached it schedules an async lookup and returns known=false.
func (v *RDNSVerifier) Check(agent string, ip netip.Addr) (verified, known bool) {
	if v == nil {
		return false, false
	}
	ag := agentByName[agent]
	if ag == nil || len(ag.RDNSSuffixes) == 0 {
		return false, false
	}
	k := rdnsKey{agent, ip.Unmap()}
	if r, ok := v.cache.Get(k); ok {
		return r, true
	}
	v.schedule(k, ag)
	return false, false
}

func (v *RDNSVerifier) schedule(k rdnsKey, ag *Agent) {
	v.mu.Lock()
	if _, ok := v.inflight[k]; ok {
		v.mu.Unlock()
		return
	}
	// Re-check the cache under the lock: a lookup that finished between the
	// caller's cache miss and this point has already stored its result (the
	// store happens before the in-flight entry is removed), so scheduling
	// again would duplicate it.
	if _, ok := v.cache.Peek(k); ok {
		v.mu.Unlock()
		return
	}
	select {
	case v.sem <- struct{}{}:
	default: // saturated: drop; a later request retries
		v.mu.Unlock()
		return
	}
	v.inflight[k] = struct{}{}
	v.wg.Add(1)
	v.mu.Unlock()
	go func() {
		defer v.wg.Done()
		defer func() { <-v.sem }()
		ctx, cancel := context.WithTimeout(context.Background(), v.timeout)
		ok, err := v.verify(ctx, k.ip, ag.RDNSSuffixes)
		cancel()
		if err == nil {
			v.cache.Add(k, ok)
		} else {
			// Remember the failure briefly so we do not hammer the resolver.
			// Errors are stored as "not verified" but only until the short TTL
			// elapses; expirable.LRU has a single TTL so we use a side timer.
			v.cache.Add(k, false)
			time.AfterFunc(v.failTTL, func() { v.cache.Remove(k) })
		}
		v.mu.Lock()
		delete(v.inflight, k)
		v.mu.Unlock()
	}()
}

// Wait blocks until all scheduled lookups finish (used by tests and shutdown).
func (v *RDNSVerifier) Wait() { v.wg.Wait() }

func (v *RDNSVerifier) verify(ctx context.Context, ip netip.Addr, suffixes []string) (bool, error) {
	names, err := v.resolver.LookupAddr(ctx, ip.String())
	if err != nil {
		if isNotFound(err) {
			return false, nil
		}
		return false, err
	}
	var lastErr error
	for _, n := range names {
		n = strings.TrimSuffix(strings.ToLower(n), ".")
		if !hasDomainSuffix(n, suffixes) {
			continue
		}
		addrs, err := v.resolver.LookupHost(ctx, n)
		if err != nil {
			if !isNotFound(err) {
				lastErr = err
			}
			continue
		}
		for _, a := range addrs {
			if pa, err := netip.ParseAddr(a); err == nil && pa.Unmap() == ip {
				return true, nil
			}
		}
	}
	return false, lastErr
}

func isNotFound(err error) bool {
	var de *net.DNSError
	if ok := asDNSError(err, &de); ok {
		return de.IsNotFound
	}
	return false
}

func hasDomainSuffix(name string, suffixes []string) bool {
	for _, s := range suffixes {
		if name == s || strings.HasSuffix(name, "."+s) {
			return true
		}
	}
	return false
}

func asDNSError(err error, target **net.DNSError) bool { return errorsAs(err, target) }
