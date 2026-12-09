package config

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"

	"antibot/internal/contract"
)

// ErrNotFound is returned when a link does not exist (or its domain is not verified).
var ErrNotFound = errors.New("config: link not found")

// Resolved is a link together with the domain it was served from.
type Resolved struct {
	Link    *contract.LinkConfig
	Domain  *contract.DomainConfig // nil for the shared default domain
	HostKey string                 // "_default" or the normalized custom host
}

// StoreOptions tunes the Store; zero values pick the documented defaults.
type StoreOptions struct {
	TTL          time.Duration // positive cache TTL (default 5s)
	NegTTL       time.Duration // negative cache TTL (default 2s)
	StaleGrace   time.Duration // how long a stale entry is re-served after a Redis error (default 1s)
	MaxEntries   int           // cache bound (default 50_000)
	RedisTimeout time.Duration // per-lookup Redis timeout (default 250ms)
	DefaultHosts []string      // hosts served as "_default"
	Now          func() time.Time
	OnCache      func(hit bool)     // optional cache hit/miss observer
	OnWhitelist  func(orgID string) // called on a whitelist.changed event ("" = all orgs)
	Log          *slog.Logger
}

type entry struct {
	res *Resolved // nil => negative entry
	exp time.Time
}

// Store resolves links from Redis through a small TTL cache that is
// invalidated by the ab:config:events pub/sub channel.
type Store struct {
	rdb   redis.UniversalClient
	opt   StoreOptions
	defs  map[string]struct{}
	mu    sync.RWMutex
	cache map[string]entry
}

// NewStore creates a Store.
func NewStore(rdb redis.UniversalClient, opt StoreOptions) *Store {
	if opt.TTL <= 0 {
		opt.TTL = 5 * time.Second
	}
	if opt.NegTTL <= 0 {
		opt.NegTTL = 2 * time.Second
	}
	if opt.StaleGrace <= 0 {
		opt.StaleGrace = time.Second
	}
	if opt.MaxEntries <= 0 {
		opt.MaxEntries = 50_000
	}
	if opt.RedisTimeout <= 0 {
		opt.RedisTimeout = 250 * time.Millisecond
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	defs := make(map[string]struct{}, len(opt.DefaultHosts))
	for _, h := range opt.DefaultHosts {
		defs[NormalizeHost(h)] = struct{}{}
	}
	return &Store{rdb: rdb, opt: opt, defs: defs, cache: make(map[string]entry, 256)}
}

// HostKey maps a Host header to its key component ("_default" for default hosts).
func (s *Store) HostKey(host string) string {
	h := NormalizeHost(host)
	if _, ok := s.defs[h]; ok {
		return contract.DefaultHostKey
	}
	return h
}

// Resolve looks up the link for (host, slug). It returns ErrNotFound for
// unknown links/unverified domains and another error when Redis failed and no
// cached value exists.
func (s *Store) Resolve(ctx context.Context, host, slug string) (*Resolved, error) {
	hk := s.HostKey(host)
	if hk == "" || hk == contract.DefaultHostKey && !s.isDefault(host) {
		return nil, ErrNotFound
	}
	return s.resolveKey(ctx, hk, slug)
}

func (s *Store) isDefault(host string) bool {
	_, ok := s.defs[NormalizeHost(host)]
	return ok
}

func (s *Store) resolveKey(ctx context.Context, hk, slug string) (*Resolved, error) {
	key := hk + ":" + slug
	now := s.opt.Now()
	s.mu.RLock()
	e, ok := s.cache[key]
	s.mu.RUnlock()
	if ok && now.Before(e.exp) {
		s.observe(true)
		return e.res.orNotFound()
	}
	s.observe(false)
	res, err := s.fetch(ctx, hk, slug)
	if err != nil {
		if ok { // Redis problem: serve stale
			s.opt.Log.Warn("redis lookup failed, serving stale link config", "err", err.Error())
			s.store(key, entry{res: e.res, exp: now.Add(s.opt.StaleGrace)})
			return e.res.orNotFound()
		}
		return nil, err
	}
	ttl := s.opt.TTL
	if res == nil {
		ttl = s.opt.NegTTL
	}
	s.store(key, entry{res: res, exp: now.Add(ttl)})
	return res.orNotFound()
}

func (r *Resolved) orNotFound() (*Resolved, error) {
	if r == nil {
		return nil, ErrNotFound
	}
	return r, nil
}

func (s *Store) observe(hit bool) {
	if s.opt.OnCache != nil {
		s.opt.OnCache(hit)
	}
}

func (s *Store) store(key string, e entry) {
	s.mu.Lock()
	if len(s.cache) >= s.opt.MaxEntries {
		now := s.opt.Now()
		for k, v := range s.cache { // drop expired first
			if now.After(v.exp) {
				delete(s.cache, k)
			}
		}
		for k := range s.cache { // still full: evict arbitrary entries (map order is random)
			if len(s.cache) < s.opt.MaxEntries {
				break
			}
			delete(s.cache, k)
		}
	}
	s.cache[key] = e
	s.mu.Unlock()
}

// fetch reads domain+link from Redis. (nil, nil) means "does not exist".
func (s *Store) fetch(ctx context.Context, hk, slug string) (*Resolved, error) {
	ctx, cancel := context.WithTimeout(ctx, s.opt.RedisTimeout)
	defer cancel()
	var dom *contract.DomainConfig
	if hk != contract.DefaultHostKey {
		raw, err := s.rdb.Get(ctx, contract.DomainKey(hk)).Bytes()
		if errors.Is(err, redis.Nil) {
			return nil, nil
		}
		if err != nil {
			return nil, fmt.Errorf("get domain: %w", err)
		}
		dom = new(contract.DomainConfig)
		if err := json.Unmarshal(raw, dom); err != nil {
			s.opt.Log.Warn("invalid domain config JSON", "host", hk)
			return nil, nil
		}
		if !dom.Verified {
			return nil, nil
		}
	}
	raw, err := s.rdb.Get(ctx, contract.LinkKey(hk, slug)).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get link: %w", err)
	}
	lc := new(contract.LinkConfig)
	if err := json.Unmarshal(raw, lc); err != nil {
		s.opt.Log.Warn("invalid link config JSON", "host", hk, "slug", slug)
		return nil, nil
	}
	return &Resolved{Link: lc, Domain: dom, HostKey: hk}, nil
}

// ResolveByID resolves a link through the ab:linkid reverse index (used when
// verifying challenge tokens, which carry only the link ID). Not cached.
func (s *Store) ResolveByID(ctx context.Context, linkID string) (*Resolved, error) {
	cctx, cancel := context.WithTimeout(ctx, s.opt.RedisTimeout)
	v, err := s.rdb.Get(cctx, contract.LinkIDKey(linkID)).Result()
	cancel()
	if errors.Is(err, redis.Nil) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get linkid: %w", err)
	}
	i := strings.LastIndexByte(v, ':')
	if i <= 0 {
		return nil, ErrNotFound
	}
	res, err := s.resolveKey(ctx, v[:i], v[i+1:])
	if err != nil {
		return nil, err
	}
	if res.Link.ID != linkID {
		return nil, ErrNotFound
	}
	return res, nil
}

// Invalidate applies a config event to the cache.
func (s *Store) Invalidate(ev contract.ConfigEvent) {
	switch ev.Type {
	case contract.EventLinkUpsert, contract.EventLinkDelete:
		hk := contract.HostKey(ev.Host)
		if ev.Slug == "" {
			s.purgeHost(hk)
			return
		}
		s.mu.Lock()
		delete(s.cache, hk+":"+ev.Slug)
		s.mu.Unlock()
	case contract.EventDomainUpsert, contract.EventDomainDelete:
		s.purgeHost(contract.HostKey(ev.Host))
	case contract.EventWhitelistChanged:
		if s.opt.OnWhitelist != nil {
			s.opt.OnWhitelist(ev.OrgID)
		}
	}
}

func (s *Store) purgeHost(hk string) {
	prefix := hk + ":"
	s.mu.Lock()
	for k := range s.cache {
		if strings.HasPrefix(k, prefix) {
			delete(s.cache, k)
		}
	}
	s.mu.Unlock()
}

// Purge empties the cache.
func (s *Store) Purge() {
	s.mu.Lock()
	clear(s.cache)
	s.mu.Unlock()
}

// Len returns the number of cached entries.
func (s *Store) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.cache)
}

// Run subscribes to ab:config:events and applies invalidations until ctx is
// done. It blocks; the go-redis subscription reconnects on its own, and events
// missed during an outage are bounded by the cache TTL (5 s).
func (s *Store) Run(ctx context.Context) {
	ps := s.rdb.Subscribe(ctx, contract.ConfigEventsChannel)
	defer ps.Close()
	ch := ps.Channel()
	for {
		select {
		case <-ctx.Done():
			return
		case m, ok := <-ch:
			if !ok {
				return
			}
			var ev contract.ConfigEvent
			if err := json.Unmarshal([]byte(m.Payload), &ev); err != nil {
				s.opt.Log.Warn("invalid config event", "err", err.Error())
				continue
			}
			s.Invalidate(ev)
		}
	}
}
