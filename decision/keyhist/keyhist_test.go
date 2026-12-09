package keyhist

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func setup(t *testing.T) (*Store, *miniredis.Miniredis, *time.Time) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { rdb.Close() })
	now := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	return New(rdb, Config{Now: func() time.Time { return now }}), mr, &now
}

func TestObserveLookup(t *testing.T) {
	ctx := context.Background()
	s, mr, now := setup(t)
	if h, err := s.Lookup(ctx, "k1"); err != nil || h.Known {
		t.Fatal(h, err)
	}
	_ = s.Observe(ctx, "k1", "d1", "chrome", VerdictHuman)
	_ = s.Observe(ctx, "k1", "d1", "chrome", VerdictHuman)
	*now = now.Add(26 * time.Hour)
	_ = s.Observe(ctx, "k1", "d2", "firefox", VerdictBot)
	_ = s.Observe(ctx, "k1", "", "", VerdictUnknown)
	h, err := s.Lookup(ctx, "k1")
	if err != nil {
		t.Fatal(err)
	}
	if !h.Known || h.N != 4 || h.Days != 2 || h.Human != 2 || h.Bot != 1 || h.Devices24h != 2 || h.UAs24h != 2 {
		t.Fatalf("%+v", h)
	}
	if ttl := mr.TTL(KeyHist + "k1"); ttl != TTLHist {
		t.Fatalf("ttl %v", ttl)
	}
	if ttl := mr.TTL(KeyDevices + "k1"); ttl != TTLDevices {
		t.Fatalf("ttl %v", ttl)
	}
	mr.FastForward(25 * time.Hour)
	h, _ = s.Lookup(ctx, "k1")
	if h.Devices24h != 0 || h.UAs24h != 0 || h.N != 4 {
		t.Fatalf("sets expire after 24h: %+v", h)
	}
}

func TestEmptyKidAndAdapter(t *testing.T) {
	ctx := context.Background()
	s, _, _ := setup(t)
	if err := s.Observe(ctx, "", "d", "u", VerdictHuman); err != nil {
		t.Fatal(err)
	}
	if h, _ := s.Lookup(ctx, ""); h.Known {
		t.Fatal("empty kid")
	}
	_ = Adapter{s}.Observe(ctx, "k", "", "", "weird")
	if h, _ := s.Lookup(ctx, "k"); h.N != 1 || h.Human != 0 || h.Bot != 0 {
		t.Fatalf("%+v", h)
	}
}

func TestRedisError(t *testing.T) {
	s, mr, _ := setup(t)
	mr.Close()
	if _, err := s.Lookup(context.Background(), "k"); err == nil {
		t.Fatal("expected error")
	}
	if err := s.Observe(context.Background(), "k", "", "", VerdictHuman); err == nil {
		t.Fatal("expected error")
	}
}
