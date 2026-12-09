// Package keyhist is the device-key history store (architecture 16.3), the
// same shape as devhist but keyed by the pseudonymous key id (kid): how often a
// key was decided human/bot, on how many distinct days it was seen, and how
// many device hashes / UA families used it in 24 h. State lives in Redis, keyed
// by the kid and hashes only.
package keyhist

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
)

// Redis key prefixes and TTLs (architecture 16.3, exact).
const (
	KeyHist    = "ab:kh:"    // HASH {first,last,n,days,human,bot}
	KeyDevices = "ab:kh:dh:" // HyperLogLog of device hashes
	KeyUAs     = "ab:kh:ua:" // HyperLogLog of UA families

	TTLHist    = 90 * 24 * time.Hour
	TTLDevices = 24 * time.Hour
	TTLUAs     = 24 * time.Hour
)

// Verdict is the outcome of a sensor/challenge-phase decision for a key.
type Verdict string

// Verdict values.
const (
	VerdictHuman   Verdict = "human"
	VerdictBot     Verdict = "bot"
	VerdictUnknown Verdict = "unknown"
)

// Config holds optional overrides.
type Config struct {
	// Now is a clock for tests.
	Now func() time.Time
}

// History is what Lookup returns; counts do not include the request being decided.
type History struct {
	Known      bool  // the kid has been observed before
	First      int64 // unix seconds of first observation
	Last       int64 // unix seconds of last observation
	N          int64 // observations
	Days       int64 // distinct UTC days with an observation
	Human, Bot int64 // verdict counters
	Devices24h int64 // distinct device hashes seen with this kid in 24 h
	UAs24h     int64 // distinct UA families seen with this kid in 24 h
}

// Store is the Redis-backed key history.
type Store struct {
	rdb redis.UniversalClient
	now func() time.Time
}

// New returns a Store. rdb must not be nil.
func New(rdb redis.UniversalClient, cfg Config) *Store {
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Store{rdb: rdb, now: now}
}

// Lookup reads the history of kid in one pipelined round trip. An empty kid
// returns a zero History.
func (s *Store) Lookup(ctx context.Context, kid string) (History, error) {
	var h History
	if kid == "" {
		return h, nil
	}
	pipe := s.rdb.Pipeline()
	hm := pipe.HMGet(ctx, KeyHist+kid, "first", "last", "n", "days", "human", "bot")
	dh := pipe.PFCount(ctx, KeyDevices+kid)
	ua := pipe.PFCount(ctx, KeyUAs+kid)
	if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, redis.Nil) {
		return History{}, err
	}
	v := hm.Val()
	if len(v) == 6 && v[2] != nil {
		h.Known = true
		h.First, h.Last, h.N = atoi(v[0]), atoi(v[1]), atoi(v[2])
		h.Days, h.Human, h.Bot = atoi(v[3]), atoi(v[4]), atoi(v[5])
	}
	h.Devices24h, h.UAs24h = dh.Val(), ua.Val()
	return h, nil
}

func atoi(v any) int64 {
	s, ok := v.(string)
	if !ok {
		return 0
	}
	n, _ := strconv.ParseInt(s, 10, 64)
	return n
}

// Observe records one decision for kid. Empty deviceHash / uaFamily are not
// added to the sets. An empty kid is a no-op.
func (s *Store) Observe(ctx context.Context, kid, deviceHash, uaFamily string, verdict Verdict) error {
	if kid == "" {
		return nil
	}
	now := s.now()
	key := KeyHist + kid
	last, err := s.rdb.HGet(ctx, key, "last").Result()
	if err != nil && !errors.Is(err, redis.Nil) {
		return err
	}
	newDay := true
	if l, perr := strconv.ParseInt(last, 10, 64); perr == nil && l/86400 == now.Unix()/86400 {
		newDay = false
	}
	ts := strconv.FormatInt(now.Unix(), 10)
	pipe := s.rdb.Pipeline()
	pipe.HSetNX(ctx, key, "first", ts)
	pipe.HSet(ctx, key, "last", ts)
	pipe.HIncrBy(ctx, key, "n", 1)
	if newDay {
		pipe.HIncrBy(ctx, key, "days", 1)
	}
	switch verdict {
	case VerdictHuman:
		pipe.HIncrBy(ctx, key, "human", 1)
	case VerdictBot:
		pipe.HIncrBy(ctx, key, "bot", 1)
	}
	pipe.Expire(ctx, key, TTLHist)
	if deviceHash != "" {
		pipe.PFAdd(ctx, KeyDevices+kid, deviceHash)
		pipe.Expire(ctx, KeyDevices+kid, TTLDevices)
	}
	if uaFamily != "" {
		pipe.PFAdd(ctx, KeyUAs+kid, uaFamily)
		pipe.Expire(ctx, KeyUAs+kid, TTLUAs)
	}
	_, err = pipe.Exec(ctx)
	return err
}

// Adapter adapts a Store to string-typed verdict observers (like devhist.Adapter).
type Adapter struct{ S *Store }

// Observe implements Observe(ctx, kid, deviceHash, uaFamily, verdict string) error.
// Unknown verdict strings count as "unknown".
func (a Adapter) Observe(ctx context.Context, kid, deviceHash, uaFamily, verdict string) error {
	v := Verdict(verdict)
	if v != VerdictHuman && v != VerdictBot {
		v = VerdictUnknown
	}
	return a.S.Observe(ctx, kid, deviceHash, uaFamily, v)
}
