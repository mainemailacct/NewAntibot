package l1proxy

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"antibot/decision/signal"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

func newEnv(t *testing.T) (*miniredis.Miniredis, *redis.Client, *clock, signal.Collector) {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	clk := &clock{t: time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)}
	return mr, rdb, clk, New(rdb, Config{Now: clk.now})
}

func req(ip, dev string, asn uint32, class signal.ASNClass, cc string) *signal.RequestContext {
	return &signal.RequestContext{
		IPHash: ip, UserAgent: "UA-" + dev, LinkID: "link1",
		Headers: []signal.Header{{Name: "accept-language", Value: "en"}},
		Enrich:  signal.Enrichment{ASN: asn, ASNClass: class, Country: cc},
		Attrs:   map[string]string{"device_id": dev},
	}
}

func find(sigs []signal.Signal, id string) *signal.Signal {
	for i := range sigs {
		if sigs[i].ID == id {
			return &sigs[i]
		}
	}
	return nil
}

func collect(t *testing.T, c signal.Collector, rc *signal.RequestContext) []signal.Signal {
	t.Helper()
	s, err := c.Collect(context.Background(), rc)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestDefs(t *testing.T) {
	_, _, _, c := newEnv(t)
	reg := signal.NewRegistry()
	if err := reg.Register(c.Defs()...); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{IDIPChurn, IDFPDiversity, IDVelocity, IDSessionBurst} {
		d, ok := reg.Lookup(id)
		if !ok || d.Description == "" || d.DefaultWeight <= 0 {
			t.Errorf("def %s: %+v", id, d)
		}
	}
	if c.Layer() != signal.LayerNetwork || c.Name() == "" {
		t.Fatal("bad name/layer")
	}
}

func TestHousehold(t *testing.T) {
	_, _, clk, c := newEnv(t)
	for i := 0; i < 40; i++ {
		clk.advance(10 * time.Second)
		rc := req("iphome", fmt.Sprintf("dev%d", i%4), 100, "residential", "CH")
		if s := collect(t, c, rc); len(s) != 0 {
			t.Fatalf("household fired: %+v", s)
		}
	}
}

func TestMobileCGNAT(t *testing.T) {
	_, _, clk, c := newEnv(t)
	var last []signal.Signal
	for i := 0; i < 200; i++ {
		clk.advance(2 * time.Second)
		rc := req("ipcgnat", fmt.Sprintf("dev%d", i), 200, "mobile", "CH")
		rc.UserAgent = fmt.Sprintf("Mozilla/5.0 (Phone %d)", i)
		last = collect(t, c, rc)
	}
	s := find(last, IDFPDiversity)
	if s == nil {
		t.Fatal("expected tiny-confidence fp_diversity")
	}
	if s.Confidence > 0.1 {
		t.Fatalf("mobile confidence too high: %v", s.Confidence)
	}
	if v := find(last, IDVelocity); v != nil && v.Confidence > 0.1 {
		t.Fatalf("velocity confidence too high: %+v", v)
	}
	if find(last, IDSessionBurst) != nil {
		t.Fatalf("unexpected: %+v", last)
	}
}

func TestCorporateNAT(t *testing.T) {
	_, _, clk, c := newEnv(t)
	var last []signal.Signal
	for i := 0; i < 50; i++ {
		clk.advance(5 * time.Second)
		rc := req("ipcorp", fmt.Sprintf("dev%d", i), 300, "business", "CH")
		last = collect(t, c, rc)
	}
	s := find(last, IDFPDiversity)
	if s == nil || s.Confidence > 0.35 {
		t.Fatalf("corp NAT fp_diversity: %+v", s)
	}
	if s := find(last, IDVelocity); s != nil && s.Confidence*s.Score > 0.5 {
		t.Fatalf("velocity too strong: %+v", s)
	}
}

func TestRotatingProxy(t *testing.T) {
	_, _, clk, c := newEnv(t)
	ccs := []string{"US", "DE", "BR"}
	var last []signal.Signal
	for i := 0; i < 8; i++ {
		clk.advance(time.Minute)
		rc := req(fmt.Sprintf("ip%d", i), "devX", uint32(1000+i), "residential", ccs[i%3])
		last = collect(t, c, rc)
	}
	s := find(last, IDIPChurn)
	if s == nil || s.Score < 0.9 || s.Confidence < 0.8 {
		t.Fatalf("ip_churn: %+v", s)
	}
}

func TestWifiCellularSwitchDoesNotFire(t *testing.T) {
	_, _, clk, c := newEnv(t)
	for i := 0; i < 6; i++ {
		clk.advance(30 * time.Second)
		var rc *signal.RequestContext
		if i%2 == 0 {
			rc = req("ipwifi", "phone", 100, "residential", "CH")
		} else {
			rc = req("ipcell"+fmt.Sprint(i), "phone", 200, "mobile", "CH")
		}
		if s := collect(t, c, rc); find(s, IDIPChurn) != nil {
			t.Fatalf("fired on wifi/cell switch: %+v", s)
		}
	}
}

func TestImpossibleTravel(t *testing.T) {
	_, _, clk, c := newEnv(t)
	collect(t, c, req("ipa", "d", 1, "residential", "CH"))
	clk.advance(time.Minute)
	s := find(collect(t, c, req("ipb", "d", 2, "residential", "JP")), IDIPChurn)
	if s == nil || s.Score < 0.6 {
		t.Fatalf("expected travel signal, got %+v", s)
	}
}

func TestClickFarmVelocity(t *testing.T) {
	_, _, clk, c := newEnv(t)
	var last []signal.Signal
	for i := 0; i < 300; i++ {
		clk.advance(200 * time.Millisecond) // 300/min
		last = collect(t, c, req("ipfarm", "dev", 100, "residential", "CH"))
	}
	s := find(last, IDVelocity)
	if s == nil || s.Score < 0.9 || s.Confidence < 0.8 {
		t.Fatalf("velocity: %+v", s)
	}
}

func TestVelocityMobileDampened(t *testing.T) {
	_, _, clk, c := newEnv(t)
	var last []signal.Signal
	for i := 0; i < 300; i++ {
		clk.advance(200 * time.Millisecond)
		last = collect(t, c, req("ipm", fmt.Sprint("d", i%50), 200, "mobile", "CH"))
	}
	if s := find(last, IDVelocity); s == nil || s.Confidence > 0.15 {
		t.Fatalf("mobile velocity: %+v", s)
	}
}

func TestCookielessSessionBurst(t *testing.T) {
	_, _, clk, c := newEnv(t)
	var last []signal.Signal
	for i := 0; i < 60; i++ {
		clk.advance(time.Second) // 60/min
		rc := req("ipbot", fmt.Sprint("fresh", i), 100, "residential", "CH")
		rc.Attrs["device_id_new"] = "1"
		last = collect(t, c, rc)
	}
	s := find(last, IDSessionBurst)
	if s == nil || s.Score < 0.9 || s.Confidence < 0.7 {
		t.Fatalf("session_burst: %+v", s)
	}
}

func TestWindowsExpire(t *testing.T) {
	mr, _, clk, c := newEnv(t)
	for i := 0; i < 8; i++ {
		clk.advance(time.Second)
		collect(t, c, req(fmt.Sprintf("ip%d", i), "devX", uint32(i+1), "residential", []string{"US", "DE", "BR"}[i%3]))
	}
	clk.advance(25 * time.Minute) // beyond 2 windows
	mr.FastForward(25 * time.Minute)
	s := collect(t, c, req("ipz", "devX", 99, "residential", "US"))
	if len(s) != 0 {
		t.Fatalf("state should have expired: %+v", s)
	}
	for _, k := range mr.Keys() {
		if ttl := mr.TTL(k); ttl <= 0 || ttl > time.Hour {
			t.Errorf("key %s ttl %v", k, ttl)
		}
	}
}

func TestKeysHaveTTLAndNoRawIdentifiers(t *testing.T) {
	mr, _, _, c := newEnv(t)
	rc := req("iphash123", "secret-device-cookie", 1, "residential", "CH")
	rc.Attrs["device_id_new"] = ""
	collect(t, c, rc)
	if len(mr.Keys()) == 0 {
		t.Fatal("no keys written")
	}
	for _, k := range mr.Keys() {
		if ttl := mr.TTL(k); ttl <= 0 || ttl > time.Hour {
			t.Errorf("key %s ttl %v", k, ttl)
		}
		if contains(k, "secret-device-cookie") {
			t.Errorf("raw device id in key %s", k)
		}
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestPrivateIPNoop(t *testing.T) {
	mr, _, _, c := newEnv(t)
	rc := req("ip", "d", 1, "residential", "CH")
	rc.Enrich.IsPrivate = true
	if s := collect(t, c, rc); len(s) != 0 || len(mr.Keys()) != 0 {
		t.Fatalf("private IP wrote/emitted: %v %v", s, mr.Keys())
	}
}

func TestRedisFailure(t *testing.T) {
	mr, _, _, c := newEnv(t)
	mr.Close()
	if _, err := c.Collect(context.Background(), req("ip", "d", 1, "residential", "CH")); err == nil {
		t.Fatal("expected error")
	}
}

func TestCanceledContext(t *testing.T) {
	_, _, _, c := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.Collect(ctx, req("ip", "d", 1, "residential", "CH")); err == nil {
		t.Fatal("expected ctx error")
	}
}

type countHook struct{ single, pipe atomic.Int64 }

func (h *countHook) DialHook(n redis.DialHook) redis.DialHook { return n }
func (h *countHook) ProcessHook(n redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		if name := cmd.Name(); name != "hello" && name != "client" && name != "ping" { // connection handshake, not ours
			h.single.Add(1)
		}
		return n(ctx, cmd)
	}
}
func (h *countHook) ProcessPipelineHook(n redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []redis.Cmder) error {
		if len(cmds) > 3 { // handshake pipelines are 1-3 commands
			h.pipe.Add(1)
		}
		return n(ctx, cmds)
	}
}

func TestSingleRoundTrip(t *testing.T) {
	_, rdb, clk, c := newEnv(t)
	if err := rdb.Ping(context.Background()).Err(); err != nil { // warm the connection (handshake commands are not ours)
		t.Fatal(err)
	}
	h := &countHook{}
	rdb.AddHook(h)
	for _, isNew := range []string{"", "1"} {
		h.single.Store(0)
		h.pipe.Store(0)
		rc := req("ip", "d", 1, "residential", "CH")
		rc.Attrs["device_id_new"] = isNew
		clk.advance(time.Second)
		collect(t, c, rc)
		if h.single.Load() != 0 || h.pipe.Load() != 1 {
			t.Fatalf("new=%q: single=%d pipelines=%d", isNew, h.single.Load(), h.pipe.Load())
		}
	}
}
