package pool

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	natstest "github.com/nats-io/nats-server/v2/test"
	"github.com/nats-io/nats.go"
	"github.com/redis/go-redis/v9"

	dpool "antibot/decision/pool"
	"antibot/decision/signal"
	"antibot/decision/signals/l8pool"
)

var poolKey = []byte("e2e-pool-key-0123456789abcdef")

const (
	secretDev = "DEVICEHASH-SECRET-VALUE"
	secretIP  = "IPHASH-SECRET-VALUE-0001"
	secretKid = "KID-SECRET-VALUE"
)

func waitFor(t *testing.T, what string, f func() bool) {
	t.Helper()
	dl := time.Now().Add(10 * time.Second)
	for time.Now().Before(dl) {
		if f() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

func TestPoolEndToEnd(t *testing.T) {
	opts := natstest.DefaultTestOptions
	opts.Port = -1
	opts.JetStream = true
	opts.StoreDir = t.TempDir()
	srv := natstest.RunServer(&opts)
	t.Cleanup(srv.Shutdown)
	nc, err := nats.Connect(srv.ClientURL())
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()

	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	ctx := context.Background()

	// Capture every byte published on the pool subject (privacy test).
	var mu sync.Mutex
	var wire []string
	if _, err := nc.Subscribe(dpool.Subject, func(m *nats.Msg) {
		mu.Lock()
		wire = append(wire, string(m.Data))
		mu.Unlock()
	}); err != nil {
		t.Fatal(err)
	}

	modes := NewModes(rdb, time.Millisecond)
	for org, m := range map[string]string{"orgA": "contribute", "orgB": "contribute", "orgC": "contribute", "orgX": "consume", "orgOff": "off", "orgD": "consume"} {
		rdb.Set(ctx, dpool.OrgCfgKey+org, m, 0)
	}
	cons, err := StartConsumer(ctx, nc, rdb, 600, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cons.Close()
	rep, err := NewReporter(ReporterOptions{Conn: nc, Key: poolKey, Modes: modes})
	if err != nil {
		t.Fatal(err)
	}
	defer rep.Close(ctx)

	col := l8pool.New(rdb, l8pool.Config{Key: poolKey, Mode: modes.Mode})
	flagged := func(org string) []signal.Signal {
		rc := &signal.RequestContext{OrgID: org, IPHash: secretIP, Phase: signal.PhaseSensor,
			Attrs: map[string]string{signal.AttrDeviceHash: secretDev}}
		s, err := col.Collect(ctx, rc)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	observe := func(org string) {
		rep.Observe(dpool.Observation{OrgID: org, Action: "BLOCK", IPHash: secretIP, DeviceHash: secretDev, Kid: secretKid})
	}
	devKey := dpool.AggKey(dpool.KindDevice, dpool.PoolID(poolKey, dpool.KindDevice, secretDev))
	members := func() int { n, _ := rdb.ZCard(ctx, devKey).Result(); return int(n) }

	// A consume org and an off org never publish.
	observe("orgD")
	observe("orgOff")
	// Two contributing orgs flag the device (poisoning attempt: org A repeats 200 times, counted once).
	observe("orgA")
	for i := 0; i < 200; i++ {
		observe("orgA")
	}
	observe("orgB")
	waitFor(t, "two members", func() bool { return members() == 2 })
	time.Sleep(200 * time.Millisecond)
	if members() != 2 {
		t.Fatalf("members %d: consume/off orgs must not contribute, repeats count once", members())
	}
	if rep.Sent() != 6 { // orgA and orgB: ip + device + kid each
		t.Fatalf("sent %d", rep.Sent())
	}

	// n = 2 < 3: a third org's request with the same device is still clean.
	if s := flagged("orgX"); len(s) != 0 {
		t.Fatalf("n=2 must be clean: %v", s)
	}
	// A third contributor tips it.
	observe("orgC")
	waitFor(t, "three members", func() bool { return members() == 3 })
	s := flagged("orgX")
	if len(s) != 1 || s[0].ID != l8pool.IDFlagged || s[0].Evidence["pool_orgs"] != "3" || s[0].Veto != signal.VetoNone {
		t.Fatalf("expected l8.pool.flagged n=3: %+v", s)
	}
	// Own reports are excluded (orgC sees only A and B) and an off org never reads.
	if s := flagged("orgC"); len(s) != 0 {
		t.Fatalf("own tag counted: %v", s)
	}
	if s := flagged("orgOff"); len(s) != 0 {
		t.Fatalf("off org must not read: %v", s)
	}

	// Privacy: nothing identifying is on the wire.
	mu.Lock()
	defer mu.Unlock()
	if len(wire) == 0 {
		t.Fatal("no wire capture")
	}
	for _, w := range wire {
		for _, secret := range []string{secretDev, secretIP, secretKid, "orgA", "orgB", "orgC"} {
			if strings.Contains(w, secret) {
				t.Fatalf("wire message leaks %q: %s", secret, w)
			}
		}
		if !strings.Contains(w, `"v":1`) || len(w) > 120 {
			t.Fatalf("unexpected wire shape: %s", w)
		}
	}
}

func TestModesDefaultAndCache(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	m := NewModes(rdb, time.Hour)
	ctx := context.Background()
	if m.Mode(ctx, "o") != dpool.ModeConsume {
		t.Fatal("default must be consume")
	}
	rdb.Set(ctx, dpool.OrgCfgKey+"o", "contribute", 0)
	if m.Mode(ctx, "o") != dpool.ModeConsume {
		t.Fatal("cached")
	}
	m2 := NewModes(rdb, time.Hour)
	if m2.Mode(ctx, "o") != dpool.ModeContribute {
		t.Fatal("read")
	}
	rdb.Set(ctx, dpool.OrgCfgKey+"bad", "garbage", 0)
	if m2.Mode(ctx, "bad") != dpool.ModeConsume {
		t.Fatal("invalid value falls back to consume")
	}
}

func TestReporterRateLimit(t *testing.T) {
	opts := natstest.DefaultTestOptions
	opts.Port = -1
	opts.JetStream = true
	opts.StoreDir = t.TempDir()
	srv := natstest.RunServer(&opts)
	t.Cleanup(srv.Shutdown)
	nc, _ := nats.Connect(srv.ClientURL())
	defer nc.Close()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	rdb.Set(context.Background(), dpool.OrgCfgKey+"flood", "contribute", 0)
	rep, err := NewReporter(ReporterOptions{Conn: nc, Key: poolKey, Modes: NewModes(rdb, time.Minute), MaxPerOrgMin: 5})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		rep.Observe(dpool.Observation{OrgID: "flood", Action: "BLOCK", DeviceHash: "d" + strings.Repeat("x", i)})
	}
	rep.Close(context.Background())
	if rep.Sent() != 5 {
		t.Fatalf("sent %d, want the per-org cap of 5", rep.Sent())
	}
}
