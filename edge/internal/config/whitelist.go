package config

import (
	"context"
	"log/slog"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"

	"antibot/internal/contract"
)

// PrefixSet is an immutable set of CIDR prefixes with fast containment checks.
type PrefixSet struct {
	byBits4 map[int]map[netip.Addr]struct{}
	byBits6 map[int]map[netip.Addr]struct{}
	bits4   []int // distinct prefix lengths present, descending
	bits6   []int
	n       int
}

// NewPrefixSet builds a set from prefixes (they are masked).
func NewPrefixSet(prefixes []netip.Prefix) *PrefixSet {
	ps := &PrefixSet{byBits4: map[int]map[netip.Addr]struct{}{}, byBits6: map[int]map[netip.Addr]struct{}{}}
	for _, p := range prefixes {
		p = p.Masked()
		m := ps.byBits6
		if p.Addr().Is4() {
			m = ps.byBits4
		}
		if m[p.Bits()] == nil {
			m[p.Bits()] = map[netip.Addr]struct{}{}
		}
		m[p.Bits()][p.Addr()] = struct{}{}
		ps.n++
	}
	for b := range ps.byBits4 {
		ps.bits4 = append(ps.bits4, b)
	}
	for b := range ps.byBits6 {
		ps.bits6 = append(ps.bits6, b)
	}
	sort.Sort(sort.Reverse(sort.IntSlice(ps.bits4)))
	sort.Sort(sort.Reverse(sort.IntSlice(ps.bits6)))
	return ps
}

// Len returns the number of prefixes.
func (ps *PrefixSet) Len() int {
	if ps == nil {
		return 0
	}
	return ps.n
}

// Contains reports whether ip falls inside any prefix of the set.
func (ps *PrefixSet) Contains(ip netip.Addr) bool {
	if ps == nil || ps.n == 0 || !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	bitsList, m := ps.bits6, ps.byBits6
	if ip.Is4() {
		bitsList, m = ps.bits4, ps.byBits4
	}
	for _, b := range bitsList {
		p, err := ip.Prefix(b)
		if err != nil {
			continue
		}
		if _, ok := m[b][p.Addr()]; ok {
			return true
		}
	}
	return false
}

// WhitelistOptions tunes the Whitelist; zero values pick defaults.
type WhitelistOptions struct {
	PollInterval time.Duration // version poll interval (default 5s)
	RedisTimeout time.Duration // default 2s
	Log          *slog.Logger
}

// Whitelist keeps the per-org CIDR whitelists in memory (CC-1). It implements
// engine.WhitelistChecker: an IP is whitelisted for org O iff it is in
// ab:whitelist:cidrs:{O} or in the platform-wide ab:whitelist:cidrs:_global.
//
// Lookups are lock-free (an immutable map swapped atomically). One org is
// reloaded on a whitelist.changed event carrying its orgId (NotifyOrg); all
// orgs are reloaded (SCAN) when ab:whitelist:version changes or when a
// whitelist.changed event has no orgId.
type Whitelist struct {
	rdb     redis.UniversalClient
	opt     WhitelistOptions
	sets    atomic.Pointer[map[string]*PrefixSet]
	version atomic.Value // string
	wake    chan struct{}
	loadMu  sync.Mutex // serialises writers

	pendMu  sync.Mutex
	pending map[string]struct{} // orgs to reload; "" = all
}

// NewWhitelist creates an empty Whitelist; call Run to keep it fresh.
func NewWhitelist(rdb redis.UniversalClient, opt WhitelistOptions) *Whitelist {
	if opt.PollInterval <= 0 {
		opt.PollInterval = 5 * time.Second
	}
	if opt.RedisTimeout <= 0 {
		opt.RedisTimeout = 2 * time.Second
	}
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	w := &Whitelist{rdb: rdb, opt: opt, wake: make(chan struct{}, 1), pending: map[string]struct{}{}}
	empty := map[string]*PrefixSet{}
	w.sets.Store(&empty)
	w.version.Store("")
	return w
}

// Contains implements engine.WhitelistChecker.
func (w *Whitelist) Contains(orgID string, ip netip.Addr) bool {
	m := *w.sets.Load()
	if orgID != "" && orgID != contract.GlobalOrgID {
		if m[orgID].Contains(ip) {
			return true
		}
	}
	return m[contract.GlobalOrgID].Contains(ip)
}

// Len returns the total number of whitelisted prefixes currently loaded.
func (w *Whitelist) Len() int {
	n := 0
	for _, ps := range *w.sets.Load() {
		n += ps.Len()
	}
	return n
}

// Notify requests an immediate reload of all orgs (non-blocking).
func (w *Whitelist) Notify() { w.NotifyOrg("") }

// NotifyOrg requests an immediate reload of one org's set ("" = all orgs).
func (w *Whitelist) NotifyOrg(orgID string) {
	w.pendMu.Lock()
	w.pending[orgID] = struct{}{}
	w.pendMu.Unlock()
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

func (w *Whitelist) loadSet(ctx context.Context, orgID string) (*PrefixSet, error) {
	members, err := w.rdb.SMembers(ctx, contract.WhitelistSetKey(orgID)).Result()
	if err != nil {
		return nil, err
	}
	prefixes := make([]netip.Prefix, 0, len(members))
	for _, m := range members {
		p, perr := ParsePrefix(m)
		if perr != nil {
			w.opt.Log.Warn("ignoring invalid whitelist entry")
			continue
		}
		prefixes = append(prefixes, p)
	}
	return NewPrefixSet(prefixes), nil
}

// ReloadOrg reads one org's set from Redis now. On error the previous set is kept.
func (w *Whitelist) ReloadOrg(ctx context.Context, orgID string) error {
	if orgID == "" {
		return w.Reload(ctx)
	}
	w.loadMu.Lock()
	defer w.loadMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, w.opt.RedisTimeout)
	defer cancel()
	ps, err := w.loadSet(ctx, orgID)
	if err != nil {
		return err
	}
	old := *w.sets.Load()
	next := make(map[string]*PrefixSet, len(old)+1)
	for k, v := range old {
		next[k] = v
	}
	if ps.Len() == 0 {
		delete(next, orgID)
	} else {
		next[orgID] = ps
	}
	w.sets.Store(&next)
	return nil
}

// Reload reads every org's set (SCAN ab:whitelist:cidrs:*) from Redis now. On
// error the previous sets are kept.
func (w *Whitelist) Reload(ctx context.Context) error {
	w.loadMu.Lock()
	defer w.loadMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, w.opt.RedisTimeout)
	defer cancel()
	ver, err := w.rdb.Get(ctx, contract.WhitelistVersionKey).Result()
	if err != nil && err != redis.Nil {
		return err
	}
	next := map[string]*PrefixSet{}
	var cursor uint64
	for {
		keys, cur, err := w.rdb.Scan(ctx, cursor, contract.WhitelistKeyPrefix+"*", 200).Result()
		if err != nil {
			return err
		}
		for _, k := range keys {
			org := strings.TrimPrefix(k, contract.WhitelistKeyPrefix)
			if org == "" {
				continue
			}
			ps, err := w.loadSet(ctx, org)
			if err != nil {
				return err
			}
			if ps.Len() > 0 {
				next[org] = ps
			}
		}
		cursor = cur
		if cursor == 0 {
			break
		}
	}
	w.sets.Store(&next)
	w.version.Store(ver)
	return nil
}

func (w *Whitelist) poll(ctx context.Context) {
	cctx, cancel := context.WithTimeout(ctx, w.opt.RedisTimeout)
	ver, err := w.rdb.Get(cctx, contract.WhitelistVersionKey).Result()
	cancel()
	if err != nil && err != redis.Nil {
		w.opt.Log.Warn("whitelist version poll failed", "err", err.Error())
		return
	}
	if ver != w.version.Load().(string) {
		if err := w.Reload(ctx); err != nil {
			w.opt.Log.Warn("whitelist reload failed", "err", err.Error())
		}
	}
}

func (w *Whitelist) drainPending(ctx context.Context) {
	w.pendMu.Lock()
	p := w.pending
	w.pending = map[string]struct{}{}
	w.pendMu.Unlock()
	if _, all := p[""]; all {
		if err := w.Reload(ctx); err != nil {
			w.opt.Log.Warn("whitelist reload failed", "err", err.Error())
		}
		return
	}
	for org := range p {
		if err := w.ReloadOrg(ctx, org); err != nil {
			w.opt.Log.Warn("whitelist org reload failed", "err", err.Error())
		}
	}
}

// Run performs the initial load, then reloads on Notify/NotifyOrg and polls the
// version until ctx is done.
func (w *Whitelist) Run(ctx context.Context) {
	if err := w.Reload(ctx); err != nil {
		w.opt.Log.Warn("initial whitelist load failed", "err", err.Error())
	}
	t := time.NewTicker(w.opt.PollInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-w.wake:
			w.drainPending(ctx)
		case <-t.C:
			w.poll(ctx)
		}
	}
}
