// Package devhist is the device-history store (architecture 15.5): per device
// hash it remembers how often the device was decided human/bot, from how many
// distinct IPs it was seen in 24 h, and how many devices share an IP in 1 h.
// All state is in Redis, keyed by hashes only (no raw IPs or fingerprints).
package devhist

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"

	"antibot/decision/signal"
)

// Redis key prefixes and TTLs (architecture 15.5, exact).
const (
	KeyDevice  = "ab:dh:"         // HASH {first,last,n,human,bot}
	KeyIPs     = "ab:dh:ips:"     // HyperLogLog of ipHashes
	KeyByIP    = "ab:dh:byip:"    // HyperLogLog of device hashes
	KeyFlagged = "ab:dh:flagged:" // STRING marker

	TTLDevice  = 30 * 24 * time.Hour
	TTLIPs     = 24 * time.Hour
	TTLByIP    = time.Hour
	TTLFlagged = 30 * 24 * time.Hour
)

// Verdict is the outcome of a sensor-phase decision for a device.
type Verdict string

// Verdict values.
const (
	VerdictHuman   Verdict = "human"
	VerdictBot     Verdict = "bot"
	VerdictUnknown Verdict = "unknown"
)

// Config holds the thresholds used for verdict semantics. Zero values take the
// defaults below.
type Config struct {
	// FlagRisk: an ObserveRisk with a bot verdict and risk >= FlagRisk flags the
	// device immediately (default 90).
	FlagRisk float64
	// FlagAfterBots: a device is also flagged once it was decided bot this many
	// times (default 3).
	FlagAfterBots int64
	// Now is a clock for tests.
	Now func() time.Time
}

func (c Config) withDefaults() Config {
	if c.FlagRisk <= 0 {
		c.FlagRisk = 90
	}
	if c.FlagAfterBots <= 0 {
		c.FlagAfterBots = 3
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return c
}

// History is what Lookup returns. The counts do not include the request being
// decided (Observe runs after the decision).
type History struct {
	Known      bool  // the device hash has been observed before
	First      int64 // unix seconds of first observation
	Last       int64 // unix seconds of last observation
	N          int64 // observations
	Human, Bot int64 // verdict counters
	Flagged    bool  // ab:dh:flagged:{dh} exists
	IPs24h     int64 // distinct ipHashes seen with this device in 24 h
	Devices1h  int64 // distinct device hashes seen from this ipHash in 1 h
}

// HumanDays approximates the number of distinct UTC days the device was
// observed on (1 or 2): 2 when first and last observation fall on different
// UTC days. The hash layout of 15.5 carries no per-day counters.
func (h History) HumanDays() int {
	if !h.Known {
		return 0
	}
	if h.First/86400 != h.Last/86400 {
		return 2
	}
	return 1
}

// Store is the Redis-backed device history.
type Store struct {
	rdb redis.UniversalClient
	cfg Config
}

// New returns a Store. rdb must not be nil.
func New(rdb redis.UniversalClient, cfg Config) *Store {
	return &Store{rdb: rdb, cfg: cfg.withDefaults()}
}

// Hash returns the device hash of a sensor payload (architecture 15.5): the
// signal.DeviceHash HMAC, or "" unless canvas.h, webgl.renderer and fonts.h are
// all present (a partial hash would make one device look like many).
func Hash(key []byte, sd *signal.SensorData) string { return signal.DeviceHash(key, sd) }

// Lookup reads the history of deviceHash and the IP-crowding of ipHash in one
// pipelined round trip. Empty deviceHash returns a zero History; empty ipHash
// skips the per-IP count.
func (s *Store) Lookup(ctx context.Context, deviceHash, ipHash string) (History, error) {
	var h History
	if deviceHash == "" {
		return h, nil
	}
	pipe := s.rdb.Pipeline()
	hm := pipe.HMGet(ctx, KeyDevice+deviceHash, "first", "last", "n", "human", "bot")
	ips := pipe.PFCount(ctx, KeyIPs+deviceHash)
	fl := pipe.Exists(ctx, KeyFlagged+deviceHash)
	var byip *redis.IntCmd
	if ipHash != "" {
		byip = pipe.PFCount(ctx, KeyByIP+ipHash)
	}
	if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, redis.Nil) {
		return History{}, err
	}
	vals := hm.Val()
	if len(vals) == 5 && vals[2] != nil {
		h.Known = true
		h.First, h.Last = atoi(vals[0]), atoi(vals[1])
		h.N, h.Human, h.Bot = atoi(vals[2]), atoi(vals[3]), atoi(vals[4])
	}
	h.IPs24h = ips.Val()
	h.Flagged = fl.Val() > 0
	if byip != nil {
		h.Devices1h = byip.Val()
	}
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

// Observe records one sensor-phase decision (pipelined writes). A bot verdict
// that brings the device's bot count to Config.FlagAfterBots flags the device.
func (s *Store) Observe(ctx context.Context, deviceHash, ipHash string, verdict Verdict) error {
	return s.observe(ctx, deviceHash, ipHash, verdict, 0)
}

// ObserveRisk is Observe plus the decision risk: a bot verdict with
// risk >= Config.FlagRisk flags the device at once (15.5).
func (s *Store) ObserveRisk(ctx context.Context, deviceHash, ipHash string, verdict Verdict, risk float64) error {
	return s.observe(ctx, deviceHash, ipHash, verdict, risk)
}

func (s *Store) observe(ctx context.Context, dh, iph string, v Verdict, risk float64) error {
	if dh == "" {
		return nil
	}
	now := strconv.FormatInt(s.cfg.Now().Unix(), 10)
	key := KeyDevice + dh
	pipe := s.rdb.Pipeline()
	pipe.HSetNX(ctx, key, "first", now)
	pipe.HSet(ctx, key, "last", now)
	pipe.HIncrBy(ctx, key, "n", 1)
	var botCnt *redis.IntCmd
	switch v {
	case VerdictHuman:
		pipe.HIncrBy(ctx, key, "human", 1)
	case VerdictBot:
		botCnt = pipe.HIncrBy(ctx, key, "bot", 1)
	}
	pipe.Expire(ctx, key, TTLDevice)
	flagNow := v == VerdictBot && risk >= s.cfg.FlagRisk
	if flagNow {
		pipe.Set(ctx, KeyFlagged+dh, "1", TTLFlagged)
	}
	if iph != "" {
		pipe.PFAdd(ctx, KeyIPs+dh, iph)
		pipe.Expire(ctx, KeyIPs+dh, TTLIPs)
		pipe.PFAdd(ctx, KeyByIP+iph, dh)
		pipe.Expire(ctx, KeyByIP+iph, TTLByIP)
	}
	if _, err := pipe.Exec(ctx); err != nil {
		return err
	}
	if botCnt != nil && !flagNow && botCnt.Val() >= s.cfg.FlagAfterBots {
		return s.rdb.Set(ctx, KeyFlagged+dh, "1", TTLFlagged).Err()
	}
	return nil
}

// Adapter adapts a Store to the edge's DeviceObserver interface
// (Observe(ctx, deviceHash, ipHash, verdict string) error).
type Adapter struct{ S *Store }

// Observe implements the edge DeviceObserver. Unknown verdict strings count as
// "unknown".
func (a Adapter) Observe(ctx context.Context, deviceHash, ipHash, verdict string) error {
	v := Verdict(verdict)
	if v != VerdictHuman && v != VerdictBot {
		v = VerdictUnknown
	}
	return a.S.Observe(ctx, deviceHash, ipHash, v)
}

// ObserveRisk implements the edge's optional RiskObserver, so a bot verdict
// with Risk >= FlagRisk flags the device immediately (fix 11).
func (a Adapter) ObserveRisk(ctx context.Context, deviceHash, ipHash, verdict string, risk float64) error {
	v := Verdict(verdict)
	if v != VerdictHuman && v != VerdictBot {
		v = VerdictUnknown
	}
	return a.S.ObserveRisk(ctx, deviceHash, ipHash, v, risk)
}
