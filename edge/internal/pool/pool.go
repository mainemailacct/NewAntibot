// Package pool wires the cross-site telemetry pool into the edge (architecture
// 17.3): the asynchronous Reporter (publishes PoolReports for orgs that opted in
// with pooling=contribute), the queue-group Consumer (aggregates reports into
// ab:pool:{kind}:{poolId}) and Modes (the org pooling setting read from Redis).
// The pure pool logic (ids, exclusions, aggregate, score) lives in decision/pool.
package pool

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"

	dpool "antibot/decision/pool"
)

// Modes resolves an org's pooling mode from ab:orgcfg:pool:{orgId} through a small
// TTL cache. An absent key or a Redis error yields the default (consume).
type Modes struct {
	rdb redis.UniversalClient
	ttl time.Duration
	now func() time.Time
	mu  sync.Mutex
	m   map[string]modeEntry
}

type modeEntry struct {
	mode string
	exp  time.Time
}

const maxModeEntries = 10_000

// NewModes returns a Modes with a cache TTL (default 15 s).
func NewModes(rdb redis.UniversalClient, ttl time.Duration) *Modes {
	if ttl <= 0 {
		ttl = 15 * time.Second
	}
	return &Modes{rdb: rdb, ttl: ttl, now: time.Now, m: map[string]modeEntry{}}
}

// Mode returns off|consume|contribute for orgID.
func (m *Modes) Mode(ctx context.Context, orgID string) string {
	now := m.now()
	m.mu.Lock()
	e, ok := m.m[orgID]
	m.mu.Unlock()
	if ok && now.Before(e.exp) {
		return e.mode
	}
	mode := dpool.ModeConsume
	cctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	v, err := m.rdb.Get(cctx, dpool.OrgCfgKey+orgID).Result()
	cancel()
	switch {
	case err == nil && dpool.ValidMode(v):
		mode = v
	case err != nil && !errors.Is(err, redis.Nil) && ok:
		mode = e.mode // keep the stale value on a Redis error
	}
	m.mu.Lock()
	if len(m.m) >= maxModeEntries {
		clear(m.m)
	}
	m.m[orgID] = modeEntry{mode: mode, exp: now.Add(m.ttl)}
	m.mu.Unlock()
	return mode
}
