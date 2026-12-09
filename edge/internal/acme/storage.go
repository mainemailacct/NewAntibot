package acme

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/redis/go-redis/v9"
)

// Redis layout (all under ab:acme:):
//
//	ab:acme:data:{key}    hash {v: sealed value, m: modified unix ms, s: plaintext size}
//	ab:acme:lock:{name}   random owner token, SET NX PX, renewed while held
//	ab:acme:status:{host} JSON written by the Manager (see status.go)
const (
	dataPrefix = "ab:acme:data:"
	lockPrefix = "ab:acme:lock:"
)

const (
	defaultLockTTL = 30 * time.Second
	lockPollEvery  = 150 * time.Millisecond
	maxScanRounds  = 100000
)

// RedisStorage is a certmagic.Storage (with Locker and lease renewal) on Redis, shared by all edge replicas.
// Values (certificates, private keys, account keys, challenge data) are AES-256-GCM encrypted at rest;
// key names stay readable so List works.
type RedisStorage struct {
	rdb     redis.UniversalClient
	sealer  *sealer
	lockTTL time.Duration

	mu    sync.Mutex
	locks map[string]*heldLock
}

type heldLock struct {
	token  string
	cancel context.CancelFunc
	done   chan struct{}
}

var (
	_ certmagic.Storage          = (*RedisStorage)(nil)
	_ certmagic.LockLeaseRenewer = (*RedisStorage)(nil)
)

// NewRedisStorage builds the storage; keys[0] encrypts, all keys decrypt.
func NewRedisStorage(rdb redis.UniversalClient, keys [][]byte) (*RedisStorage, error) {
	s, err := newSealer(keys)
	if err != nil {
		return nil, err
	}
	return &RedisStorage{rdb: rdb, sealer: s, lockTTL: defaultLockTTL, locks: map[string]*heldLock{}}, nil
}

func cleanKey(k string) string { return strings.Trim(k, "/") }

// Store implements certmagic.Storage.
func (s *RedisStorage) Store(ctx context.Context, key string, value []byte) error {
	key = cleanKey(key)
	blob, err := s.sealer.seal(key, value)
	if err != nil {
		return err
	}
	return s.rdb.HSet(ctx, dataPrefix+key, "v", blob, "m", time.Now().UnixMilli(), "s", len(value)).Err()
}

// Load implements certmagic.Storage; a missing key yields fs.ErrNotExist.
func (s *RedisStorage) Load(ctx context.Context, key string) ([]byte, error) {
	key = cleanKey(key)
	b, err := s.rdb.HGet(ctx, dataPrefix+key, "v").Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, fs.ErrNotExist
	}
	if err != nil {
		return nil, err
	}
	return s.sealer.open(key, b)
}

// Delete implements certmagic.Storage; a directory prefix deletes everything below it.
func (s *RedisStorage) Delete(ctx context.Context, key string) error {
	key = cleanKey(key)
	keys, err := s.scan(ctx, key+"/")
	if err != nil {
		return err
	}
	keys = append(keys, key)
	rk := make([]string, len(keys))
	for i, k := range keys {
		rk[i] = dataPrefix + k
	}
	return s.rdb.Del(ctx, rk...).Err()
}

// Exists implements certmagic.Storage (file or directory).
func (s *RedisStorage) Exists(ctx context.Context, key string) bool {
	key = cleanKey(key)
	if n, err := s.rdb.Exists(ctx, dataPrefix+key).Result(); err == nil && n > 0 {
		return true
	}
	ks, err := s.scan(ctx, key+"/")
	return err == nil && len(ks) > 0
}

// List implements certmagic.Storage. Recursive returns every key below path; otherwise the immediate
// children (files and directories) of path.
func (s *RedisStorage) List(ctx context.Context, path string, recursive bool) ([]string, error) {
	path = cleanKey(path)
	prefix := path + "/"
	if path == "" {
		prefix = ""
	}
	all, err := s.scan(ctx, prefix)
	if err != nil {
		return nil, err
	}
	if recursive {
		return all, nil
	}
	seen := map[string]struct{}{}
	var out []string
	for _, k := range all {
		rest := strings.TrimPrefix(k, prefix)
		name := prefix + strings.SplitN(rest, "/", 2)[0]
		if _, ok := seen[name]; !ok {
			seen[name] = struct{}{}
			out = append(out, name)
		}
	}
	return out, nil
}

// Stat implements certmagic.Storage.
func (s *RedisStorage) Stat(ctx context.Context, key string) (certmagic.KeyInfo, error) {
	key = cleanKey(key)
	m, err := s.rdb.HMGet(ctx, dataPrefix+key, "m", "s").Result()
	if err != nil {
		return certmagic.KeyInfo{}, err
	}
	if len(m) == 2 && m[0] != nil {
		ms, _ := strconv.ParseInt(asString(m[0]), 10, 64)
		sz, _ := strconv.ParseInt(asString(m[1]), 10, 64)
		return certmagic.KeyInfo{Key: key, Modified: time.UnixMilli(ms), Size: sz, IsTerminal: true}, nil
	}
	if ks, err := s.scan(ctx, key+"/"); err == nil && len(ks) > 0 {
		return certmagic.KeyInfo{Key: key, IsTerminal: false}, nil
	}
	return certmagic.KeyInfo{}, fs.ErrNotExist
}

func asString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

// scan returns all stored keys that start with prefix.
func (s *RedisStorage) scan(ctx context.Context, prefix string) ([]string, error) {
	var out []string
	var cursor uint64
	match := escapeGlob(dataPrefix+prefix) + "*"
	for i := 0; i < maxScanRounds; i++ {
		keys, next, err := s.rdb.Scan(ctx, cursor, match, 500).Result()
		if err != nil {
			return nil, err
		}
		for _, k := range keys {
			out = append(out, strings.TrimPrefix(k, dataPrefix))
		}
		if cursor = next; cursor == 0 {
			break
		}
	}
	return out, nil
}

func escapeGlob(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '*', '?', '[', ']', '\\':
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// ---- locking -------------------------------------------------------------------------------------------

var luaRenew = redis.NewScript(`if redis.call("get",KEYS[1])==ARGV[1] then return redis.call("pexpire",KEYS[1],ARGV[2]) else return 0 end`)
var luaUnlock = redis.NewScript(`if redis.call("get",KEYS[1])==ARGV[1] then return redis.call("del",KEYS[1]) else return 0 end`)

// TryLock acquires name without blocking: SET NX PX with a random owner token, then a goroutine renews the
// lease every ttl/3 until Unlock. A crashed holder's lock expires after the TTL.
func (s *RedisStorage) TryLock(ctx context.Context, name string) (bool, error) {
	tok := make([]byte, 16)
	if _, err := rand.Read(tok); err != nil {
		return false, err
	}
	token := hex.EncodeToString(tok)
	ok, err := s.rdb.SetNX(ctx, lockPrefix+name, token, s.lockTTL).Result()
	if err != nil || !ok {
		return false, err
	}
	rctx, cancel := context.WithCancel(context.Background())
	hl := &heldLock{token: token, cancel: cancel, done: make(chan struct{})}
	s.mu.Lock()
	s.locks[name] = hl
	s.mu.Unlock()
	go func() {
		defer close(hl.done)
		t := time.NewTicker(s.lockTTL / 3)
		defer t.Stop()
		for {
			select {
			case <-rctx.Done():
				return
			case <-t.C:
				c, cc := context.WithTimeout(rctx, s.lockTTL/3)
				_ = luaRenew.Run(c, s.rdb, []string{lockPrefix + name}, token, s.lockTTL.Milliseconds()).Err()
				cc()
			}
		}
	}()
	return true, nil
}

// Lock blocks until the named lock is acquired or ctx ends.
func (s *RedisStorage) Lock(ctx context.Context, name string) error {
	for {
		ok, err := s.TryLock(ctx, name)
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(lockPollEvery):
		}
	}
}

// Unlock releases a lock acquired by this storage value; it never releases another owner's lock.
func (s *RedisStorage) Unlock(ctx context.Context, name string) error {
	s.mu.Lock()
	hl := s.locks[name]
	delete(s.locks, name)
	s.mu.Unlock()
	if hl == nil {
		return nil
	}
	hl.cancel()
	<-hl.done
	return luaUnlock.Run(ctx, s.rdb, []string{lockPrefix + name}, hl.token).Err()
}

// RenewLockLease implements certmagic.LockLeaseRenewer: extends the lease of a lock this storage holds.
func (s *RedisStorage) RenewLockLease(ctx context.Context, lockKey string, leaseDuration time.Duration) error {
	s.mu.Lock()
	hl := s.locks[lockKey]
	s.mu.Unlock()
	if hl == nil {
		return errors.New("acme: lock not held")
	}
	n, err := luaRenew.Run(ctx, s.rdb, []string{lockPrefix + lockKey}, hl.token, leaseDuration.Milliseconds()).Int()
	if err != nil {
		return err
	}
	if n == 0 {
		return errors.New("acme: lock lost")
	}
	return nil
}
