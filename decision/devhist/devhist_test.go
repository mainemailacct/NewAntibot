package devhist_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"antibot/decision/devhist"
	"antibot/decision/signal"
)

func setup(t *testing.T) (*devhist.Store, *miniredis.Miniredis, *time.Time) {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { rdb.Close() })
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	return devhist.New(rdb, devhist.Config{Now: func() time.Time { return now }}), mr, &now
}

func TestObserveLookupAndTTLs(t *testing.T) {
	s, mr, _ := setup(t)
	ctx := context.Background()
	h, err := s.Lookup(ctx, "dev1", "ip1")
	if err != nil || h.Known || h.N != 0 || h.IPs24h != 0 {
		t.Fatalf("%+v %v", h, err)
	}
	for i := 0; i < 3; i++ {
		if err := s.Observe(ctx, "dev1", fmt.Sprintf("ip%d", i), devhist.VerdictHuman); err != nil {
			t.Fatal(err)
		}
	}
	_ = s.Observe(ctx, "dev1", "ip0", devhist.VerdictUnknown)
	_ = s.Observe(ctx, "dev2", "ip0", devhist.VerdictBot)
	h, err = s.Lookup(ctx, "dev1", "ip0")
	if err != nil {
		t.Fatal(err)
	}
	if !h.Known || h.N != 4 || h.Human != 3 || h.Bot != 0 || h.IPs24h != 3 || h.Devices1h != 2 || h.Flagged {
		t.Fatalf("%+v", h)
	}
	if h.First != 1767268800 || h.Last != h.First || h.HumanDays() != 1 {
		t.Fatalf("times %+v", h)
	}
	for k, want := range map[string]time.Duration{
		devhist.KeyDevice + "dev1": devhist.TTLDevice,
		devhist.KeyIPs + "dev1":    24 * time.Hour,
		devhist.KeyByIP + "ip0":    time.Hour,
	} {
		if got := mr.TTL(k); got != want {
			t.Errorf("TTL %s = %v want %v", k, got, want)
		}
	}
	if devhist.TTLDevice != 720*time.Hour || devhist.TTLFlagged != 720*time.Hour {
		t.Fatal("ttl constants")
	}
}

func TestHyperLogLogDedup(t *testing.T) {
	s, _, _ := setup(t)
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		_ = s.Observe(ctx, "d", "same", devhist.VerdictHuman)
	}
	h, _ := s.Lookup(ctx, "d", "same")
	if h.IPs24h != 1 || h.Devices1h != 1 || h.N != 5 {
		t.Fatalf("%+v", h)
	}
}

func TestFlagging(t *testing.T) {
	s, mr, _ := setup(t)
	ctx := context.Background()
	_ = s.ObserveRisk(ctx, "a", "i", devhist.VerdictBot, 89)
	if h, _ := s.Lookup(ctx, "a", "i"); h.Flagged || h.Bot != 1 {
		t.Fatalf("%+v", h)
	}
	_ = s.ObserveRisk(ctx, "b", "i", devhist.VerdictBot, 95)
	h, _ := s.Lookup(ctx, "b", "i")
	if !h.Flagged {
		t.Fatal("risk>=90 should flag")
	}
	if mr.TTL(devhist.KeyFlagged+"b") != devhist.TTLFlagged {
		t.Fatal("flag ttl")
	}
	// repeated bot verdicts flag via the counter
	for i := 0; i < 3; i++ {
		_ = s.Observe(ctx, "c", "i", devhist.VerdictBot)
	}
	if h, _ := s.Lookup(ctx, "c", "i"); !h.Flagged || h.Bot != 3 {
		t.Fatalf("%+v", h)
	}
	// human verdict with high risk never flags
	_ = s.ObserveRisk(ctx, "d", "i", devhist.VerdictHuman, 99)
	if h, _ := s.Lookup(ctx, "d", "i"); h.Flagged {
		t.Fatal("human flagged")
	}
}

func TestHumanDaysAndEmpty(t *testing.T) {
	s, _, now := setup(t)
	ctx := context.Background()
	_ = s.Observe(ctx, "d", "i", devhist.VerdictHuman)
	*now = now.Add(36 * time.Hour)
	_ = s.Observe(ctx, "d", "i", devhist.VerdictHuman)
	h, _ := s.Lookup(ctx, "d", "")
	if h.HumanDays() != 2 || h.Devices1h != 0 {
		t.Fatalf("%+v", h)
	}
	if (devhist.History{}).HumanDays() != 0 {
		t.Fatal("unknown days")
	}
	if err := s.Observe(ctx, "", "i", devhist.VerdictBot); err != nil {
		t.Fatal(err)
	}
	if h, err := s.Lookup(ctx, "", "i"); err != nil || h.Known {
		t.Fatal("empty hash")
	}
	// no ip: device hash only
	_ = s.Observe(ctx, "noip", "", devhist.VerdictHuman)
	if h, _ := s.Lookup(ctx, "noip", ""); h.N != 1 || h.IPs24h != 0 {
		t.Fatalf("%+v", h)
	}
}

func TestAdapter(t *testing.T) {
	s, _, _ := setup(t)
	a := devhist.Adapter{S: s}
	ctx := context.Background()
	_ = a.Observe(ctx, "d", "i", "human")
	_ = a.Observe(ctx, "d", "i", "weird")
	h, _ := s.Lookup(ctx, "d", "i")
	if h.N != 2 || h.Human != 1 {
		t.Fatalf("%+v", h)
	}
}

func TestRedisErrors(t *testing.T) {
	s, mr, _ := setup(t)
	mr.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := s.Lookup(ctx, "d", "i"); err == nil {
		t.Fatal("lookup error expected")
	}
	if err := s.Observe(ctx, "d", "i", devhist.VerdictHuman); err == nil {
		t.Fatal("observe error expected")
	}
}

func i(v int) *int { return &v }

func TestHashCompleteness(t *testing.T) {
	key := []byte("k")
	full := &signal.SensorData{L4: &signal.SensorL4{
		Canvas: &signal.SensorCanvas{H: "c"}, WebGL: &signal.SensorWebGL{Renderer: "r"}, Fonts: &signal.SensorFonts{H: "f"},
		HW: &signal.SensorHW{Cores: i(8)}}}
	h := devhist.Hash(key, full)
	if len(h) != 32 || h != signal.DeviceHash(key, full) {
		t.Fatalf("hash %q", h)
	}
	for name, sd := range map[string]*signal.SensorData{
		"nil": nil, "nol4": {}, "nocanvas": {L4: &signal.SensorL4{WebGL: full.L4.WebGL, Fonts: full.L4.Fonts}},
		"nowebgl":     {L4: &signal.SensorL4{Canvas: full.L4.Canvas, Fonts: full.L4.Fonts}},
		"nofonts":     {L4: &signal.SensorL4{Canvas: full.L4.Canvas, WebGL: full.L4.WebGL}},
		"emptycanvas": {L4: &signal.SensorL4{Canvas: &signal.SensorCanvas{}, WebGL: full.L4.WebGL, Fonts: full.L4.Fonts}},
	} {
		if devhist.Hash(key, sd) != "" {
			t.Errorf("%s: want empty hash", name)
		}
	}
}

func TestAdapterObserveRiskFlagsHighRiskBot(t *testing.T) {
	s, _, _ := setup(t)
	a := devhist.Adapter{S: s}
	ctx := context.Background()
	_ = a.ObserveRisk(ctx, "lo", "i", "bot", 89)
	_ = a.ObserveRisk(ctx, "hi", "i", "bot", 95)
	_ = a.ObserveRisk(ctx, "hum", "i", "human", 99)
	if h, _ := s.Lookup(ctx, "lo", "i"); h.Flagged {
		t.Fatal("risk 89 must not flag")
	}
	if h, _ := s.Lookup(ctx, "hi", "i"); !h.Flagged {
		t.Fatal("bot with risk >= 90 must flag")
	}
	if h, _ := s.Lookup(ctx, "hum", "i"); h.Flagged {
		t.Fatal("human flagged")
	}
}
