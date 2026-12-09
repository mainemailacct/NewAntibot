package l7keyhist

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"antibot/decision/keyhist"
	"antibot/decision/signal"
)

type fake struct {
	h   keyhist.History
	err error
}

func (f fake) Lookup(context.Context, string) (keyhist.History, error) { return f.h, f.err }

func run(t *testing.T, h keyhist.History, attrs map[string]string) map[string]signal.Signal {
	t.Helper()
	if attrs == nil {
		attrs = map[string]string{"kid": "k", "key_status": "ok"}
	}
	s, err := New(fake{h: h}, Config{}).Collect(context.Background(), &signal.RequestContext{Attrs: attrs})
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]signal.Signal{}
	for _, x := range s {
		m[x.ID] = x
	}
	return m
}

func TestContinuity(t *testing.T) {
	if len(run(t, keyhist.History{Known: true, N: 1, Human: 1, Days: 1}, nil)) != 0 {
		t.Fatal("one sighting")
	}
	if len(run(t, keyhist.History{Known: true, N: 2, Human: 2, Days: 1}, nil)) != 0 {
		t.Fatal("one day")
	}
	if _, ok := run(t, keyhist.History{Known: true, N: 2, Human: 2, Days: 2}, nil)[IDContinuity]; !ok {
		t.Fatal("continuity")
	}
	if len(run(t, keyhist.History{Known: true, N: 3, Human: 2, Bot: 1, Days: 2}, nil)) != 0 {
		t.Fatal("bot verdict blocks trust")
	}
	if len(run(t, keyhist.History{Known: true, Human: 5, Days: 5, UAs24h: 2}, nil)[IDContinuity].ID) != 0 {
		t.Fatal("drift blocks trust")
	}
}

func TestBadAndDrift(t *testing.T) {
	m := run(t, keyhist.History{Known: true, Bot: 3, Human: 1}, nil)
	if _, ok := m[IDBadHistory]; !ok {
		t.Fatal("bad")
	}
	if len(run(t, keyhist.History{Bot: 3, Human: 2}, nil)) != 0 {
		t.Fatal("bot not > 2x human")
	}
	if len(run(t, keyhist.History{Devices24h: 2, UAs24h: 1}, nil)) != 0 {
		t.Fatal("2 devices / 1 UA is normal")
	}
	if _, ok := run(t, keyhist.History{Devices24h: 3}, nil)[IDFPDrift]; !ok {
		t.Fatal("3 devices")
	}
	if _, ok := run(t, keyhist.History{UAs24h: 2}, nil)[IDFPDrift]; !ok {
		t.Fatal("2 UAs")
	}
}

func TestNeedsValidKid(t *testing.T) {
	h := keyhist.History{Bot: 9, Devices24h: 9}
	for _, a := range []map[string]string{{}, {"kid": "k"}, {"kid": "k", "key_status": "invalid"}, {"key_status": "ok"}} {
		if len(run(t, h, a)) != 0 {
			t.Fatalf("%v", a)
		}
	}
}

func TestRedisErrorIsCollectorError(t *testing.T) {
	_, err := New(fake{err: context.DeadlineExceeded}, Config{}).Collect(context.Background(),
		&signal.RequestContext{Attrs: map[string]string{"kid": "k", "key_status": "ok"}})
	if err == nil {
		t.Fatal("expected error")
	}
	mr := miniredis.RunT(t)
	st := keyhist.New(redis.NewClient(&redis.Options{Addr: mr.Addr()}), keyhist.Config{})
	mr.Close()
	if _, err := New(st, Config{}).Collect(context.Background(),
		&signal.RequestContext{Attrs: map[string]string{"kid": "k", "key_status": "ok"}}); err == nil {
		t.Fatal("expected error with dead redis")
	}
}

func TestEndToEndMiniredis(t *testing.T) {
	ctx := context.Background()
	mr := miniredis.RunT(t)
	now := time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC)
	st := keyhist.New(redis.NewClient(&redis.Options{Addr: mr.Addr()}), keyhist.Config{Now: func() time.Time { return now }})
	rc := &signal.RequestContext{Attrs: map[string]string{"kid": "kk", "key_status": "ok"}}
	c := New(st, Config{})
	_ = st.Observe(ctx, "kk", "d", "chrome", keyhist.VerdictHuman)
	now = now.Add(30 * time.Hour)
	_ = st.Observe(ctx, "kk", "d", "chrome", keyhist.VerdictHuman)
	s, err := c.Collect(ctx, rc)
	if err != nil || len(s) != 1 || s[0].ID != IDContinuity {
		t.Fatal(s, err)
	}
	// anti-detect profile: 3 fingerprints
	_ = st.Observe(ctx, "kk", "d2", "chrome", keyhist.VerdictHuman)
	_ = st.Observe(ctx, "kk", "d3", "chrome", keyhist.VerdictHuman)
	s, _ = c.Collect(ctx, rc)
	if len(s) != 1 || s[0].ID != IDFPDrift {
		t.Fatal(s)
	}
}
