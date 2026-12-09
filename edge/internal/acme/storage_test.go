package acme

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io/fs"
	"sort"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func testKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func newStore(t *testing.T, mr *miniredis.Miniredis, keys ...[]byte) *RedisStorage {
	t.Helper()
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	s, err := NewRedisStorage(rdb, keys)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestStorageConformance(t *testing.T) {
	mr := miniredis.RunT(t)
	s := newStore(t, mr, testKey(t))
	ctx := context.Background()

	if _, err := s.Load(ctx, "certificates/a/a.crt"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("load missing: %v", err)
	}
	if _, err := s.Stat(ctx, "certificates/a/a.crt"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("stat missing: %v", err)
	}
	if s.Exists(ctx, "certificates") {
		t.Fatal("exists on empty")
	}
	if err := s.Delete(ctx, "nope"); err != nil {
		t.Fatalf("delete missing must not fail: %v", err)
	}

	files := map[string][]byte{
		"certificates/ca/a.test/a.test.crt": []byte("CERT-A"),
		"certificates/ca/a.test/a.test.key": []byte("KEY-A"),
		"certificates/ca/b.test/b.test.crt": []byte("CERT-B"),
		"acme/ca/users/u/user.json":         []byte("{}"),
	}
	for k, v := range files {
		if err := s.Store(ctx, k, v); err != nil {
			t.Fatal(err)
		}
	}
	for k, v := range files {
		got, err := s.Load(ctx, k)
		if err != nil || !bytes.Equal(got, v) {
			t.Fatalf("load %s: %q %v", k, got, err)
		}
	}
	// overwrite
	if err := s.Store(ctx, "certificates/ca/a.test/a.test.crt", []byte("CERT-A2")); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Load(ctx, "/certificates/ca/a.test/a.test.crt/"); string(got) != "CERT-A2" {
		t.Fatalf("overwrite/normalise: %q", got)
	}

	if !s.Exists(ctx, "certificates/ca/a.test/a.test.key") || !s.Exists(ctx, "certificates/ca") {
		t.Fatal("exists file/dir")
	}
	fi, err := s.Stat(ctx, "certificates/ca/a.test/a.test.key")
	if err != nil || !fi.IsTerminal || fi.Size != 5 || time.Since(fi.Modified) > time.Minute {
		t.Fatalf("stat file: %+v %v", fi, err)
	}
	di, err := s.Stat(ctx, "certificates/ca")
	if err != nil || di.IsTerminal {
		t.Fatalf("stat dir: %+v %v", di, err)
	}

	got, err := s.List(ctx, "certificates/ca", false)
	sort.Strings(got)
	if err != nil || len(got) != 2 || got[0] != "certificates/ca/a.test" || got[1] != "certificates/ca/b.test" {
		t.Fatalf("list non-recursive: %v %v", got, err)
	}
	got, err = s.List(ctx, "certificates", true)
	sort.Strings(got)
	if err != nil || len(got) != 3 || got[0] != "certificates/ca/a.test/a.test.crt" {
		t.Fatalf("list recursive: %v %v", got, err)
	}
	// a sibling with a common string prefix is not part of the directory
	if err := s.Store(ctx, "certificates/ca2/x", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if got, _ = s.List(ctx, "certificates/ca", true); len(got) != 3 {
		t.Fatalf("prefix boundary: %v", got)
	}

	// deleting a directory removes everything below it, and only that
	if err := s.Delete(ctx, "certificates/ca/a.test"); err != nil {
		t.Fatal(err)
	}
	if s.Exists(ctx, "certificates/ca/a.test/a.test.crt") || !s.Exists(ctx, "certificates/ca/b.test/b.test.crt") {
		t.Fatal("directory delete")
	}
	if err := s.Delete(ctx, "certificates/ca/b.test/b.test.crt"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(ctx, "certificates/ca/b.test/b.test.crt"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("deleted file still loads")
	}
}

func TestStorageEncryptedAtRest(t *testing.T) {
	mr := miniredis.RunT(t)
	k1, k2 := testKey(t), testKey(t)
	s := newStore(t, mr, k1)
	ctx := context.Background()
	secret := []byte("-----BEGIN EC " + "PRIVATE KEY----- super secret")
	if err := s.Store(ctx, "certificates/ca/x/x.key", secret); err != nil {
		t.Fatal(err)
	}
	raw := mr.HGet(dataPrefix+"certificates/ca/x/x.key", "v")
	if raw == "" || bytes.Contains([]byte(raw), []byte("super secret")) || bytes.Contains([]byte(raw), []byte("PRIVATE KEY")) {
		t.Fatal("value is not encrypted at rest")
	}
	// a value moved to another key name does not decrypt (name is AAD)
	mr.HSet(dataPrefix+"certificates/ca/y/y.key", "v", raw)
	if _, err := s.Load(ctx, "certificates/ca/y/y.key"); err == nil {
		t.Fatal("value decrypted under a different key name")
	}
	// wrong key
	other := newStore(t, mr, k2)
	if _, err := other.Load(ctx, "certificates/ca/x/x.key"); err == nil {
		t.Fatal("decrypted with an unrelated key")
	}
	// rotation: new key first, old key kept for decryption
	rot := newStore(t, mr, k2, k1)
	if got, err := rot.Load(ctx, "certificates/ca/x/x.key"); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("rotation load: %v", err)
	}
	if err := rot.Store(ctx, "certificates/ca/x/x.key", secret); err != nil {
		t.Fatal(err)
	}
	if got, err := other.Load(ctx, "certificates/ca/x/x.key"); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("value rewritten under the new key must load with only the new key: %v", err)
	}
}

func TestLockContentionAcrossEdges(t *testing.T) {
	mr := miniredis.RunT(t)
	k := testKey(t)
	a, b := newStore(t, mr, k), newStore(t, mr, k)
	ctx := context.Background()

	if err := a.Lock(ctx, "issue_cert_a.test"); err != nil {
		t.Fatal(err)
	}
	if ok, err := b.TryLock(ctx, "issue_cert_a.test"); err != nil || ok {
		t.Fatalf("second edge got the lock: %v %v", ok, err)
	}
	// a different name is independent
	if ok, err := b.TryLock(ctx, "issue_cert_b.test"); err != nil || !ok {
		t.Fatalf("independent lock: %v %v", ok, err)
	}
	_ = b.Unlock(ctx, "issue_cert_b.test")

	// b blocks until a releases
	acquired := make(chan error, 1)
	go func() { acquired <- b.Lock(ctx, "issue_cert_a.test") }()
	select {
	case <-acquired:
		t.Fatal("Lock returned while held")
	case <-time.After(400 * time.Millisecond):
	}
	if err := a.Unlock(ctx, "issue_cert_a.test"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-acquired:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Lock did not acquire after release")
	}
	_ = b.Unlock(ctx, "issue_cert_a.test")
	if mr.Exists(lockPrefix + "issue_cert_a.test") {
		t.Fatal("lock key left behind")
	}

	// Lock honours context cancellation
	_ = a.Lock(ctx, "held")
	cctx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	if err := b.Lock(cctx, "held"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline, got %v", err)
	}
	_ = a.Unlock(ctx, "held")
}

func TestLockRenewedWhileHeldAndExpiresAfterCrash(t *testing.T) {
	mr := miniredis.RunT(t)
	k := testKey(t)
	a, b := newStore(t, mr, k), newStore(t, mr, k)
	a.lockTTL, b.lockTTL = 600*time.Millisecond, 600*time.Millisecond
	ctx := context.Background()

	if ok, _ := a.TryLock(ctx, "n"); !ok {
		t.Fatal("lock")
	}
	// miniredis TTLs only move when told to; fast-forward in steps while the renewer refreshes the lease
	for i := 0; i < 5; i++ {
		time.Sleep(250 * time.Millisecond)
		mr.FastForward(250 * time.Millisecond)
		if ok, _ := b.TryLock(ctx, "n"); ok {
			t.Fatal("lease was not renewed while the lock was held")
		}
	}
	if err := a.RenewLockLease(ctx, "n", time.Second); err != nil {
		t.Fatal(err)
	}
	// "crash": stop renewing without unlocking, lease runs out
	a.mu.Lock()
	hl := a.locks["n"]
	a.mu.Unlock()
	hl.cancel()
	<-hl.done
	mr.FastForward(2 * time.Second)
	if ok, err := b.TryLock(ctx, "n"); err != nil || !ok {
		t.Fatalf("expired lock not acquirable: %v %v", ok, err)
	}
	// a's Unlock must not remove b's lock
	_ = a.Unlock(ctx, "n")
	if !mr.Exists(lockPrefix + "n") {
		t.Fatal("stale owner released another owner's lock")
	}
	_ = b.Unlock(ctx, "n")
}
