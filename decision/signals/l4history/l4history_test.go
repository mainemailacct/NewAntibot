package l4history

import (
	"context"
	"errors"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"antibot/decision/devhist"
	"antibot/decision/engine"
	"antibot/decision/signal"
)

type fake struct {
	h   devhist.History
	err error
}

func (f fake) Lookup(context.Context, string, string) (devhist.History, error) { return f.h, f.err }

func run(t *testing.T, h devhist.History, mut func(*signal.RequestContext)) map[string]signal.Signal {
	t.Helper()
	rc := &signal.RequestContext{IPHash: "iph", Attrs: map[string]string{"device_hash": "dh"}}
	if mut != nil {
		mut(rc)
	}
	s, err := New(fake{h: h}, Config{}).Collect(context.Background(), rc)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]signal.Signal{}
	for _, x := range s {
		m[x.ID] = x
	}
	return m
}

func TestManyIPsAndMobileIOS(t *testing.T) {
	if s := run(t, devhist.History{IPs24h: 5}, nil); len(s) != 0 {
		t.Fatalf("at limit: %v", s)
	}
	if s := run(t, devhist.History{IPs24h: 7}, nil); s[IDManyIPs].Score != 0.7 {
		t.Fatalf("%v", s)
	}
	if s := run(t, devhist.History{IPs24h: 100}, nil); s[IDManyIPs].Score != 1 {
		t.Fatal("cap")
	}
	mobile := func(rc *signal.RequestContext) { rc.Enrich.ASNClass = "mobile" }
	if s := run(t, devhist.History{IPs24h: 10}, mobile); len(s) != 0 {
		t.Fatalf("mobile relax: %v", s)
	}
	if s := run(t, devhist.History{IPs24h: 11}, mobile); len(s) != 1 {
		t.Fatalf("mobile limit: %v", s)
	}
	ios := func(rc *signal.RequestContext) { rc.Enrich.Device.OS = "ios" }
	if s := run(t, devhist.History{IPs24h: 20}, ios); len(s) != 0 {
		t.Fatalf("ios relax: %v", s)
	}
}

func TestIPCrowded(t *testing.T) {
	if s := run(t, devhist.History{Devices1h: 8}, nil); len(s) != 0 {
		t.Fatal("at limit")
	}
	if s := run(t, devhist.History{Devices1h: 12}, nil); s[IDIPCrowded].Score != 0.7 {
		t.Fatalf("%v", s)
	}
	if s := run(t, devhist.History{Devices1h: 31}, func(rc *signal.RequestContext) { rc.Enrich.ASNClass = "mobile" }); len(s) != 0 {
		t.Fatalf("cgnat relax: %v", s)
	}
	if s := run(t, devhist.History{Devices1h: 500}, func(rc *signal.RequestContext) { rc.Enrich.IsPrivate = true }); len(s) != 0 {
		t.Fatal("private ip")
	}
	if s := run(t, devhist.History{Devices1h: 500}, func(rc *signal.RequestContext) { rc.IPHash = "" }); len(s) != 0 {
		t.Fatal("no iphash")
	}
	if s := run(t, devhist.History{Devices1h: 100}, nil); s[IDIPCrowded].Score != 1 {
		t.Fatal("cap")
	}
}

func TestBadAndGoodHistory(t *testing.T) {
	if s := run(t, devhist.History{Known: true, Bot: 2, N: 2}, nil); len(s) != 0 {
		t.Fatal("2 bots")
	}
	if s := run(t, devhist.History{Known: true, Bot: 3, N: 3}, nil); s[IDBadHistory].Score != 0.8 {
		t.Fatal("3 bots")
	}
	if s := run(t, devhist.History{Known: true, Bot: 3, Human: 5, N: 8, First: 0, Last: 200000}, nil); s[IDBadHistory].ID != "" || s[IDGoodHistory].ID != "" {
		t.Fatalf("mixed history: %v", s)
	}
	if s := run(t, devhist.History{Known: true, Flagged: true}, nil); s[IDBadHistory].Score != 1 {
		t.Fatal("flagged")
	}
	good := devhist.History{Known: true, Human: 3, N: 3, First: 0, Last: 90000}
	if s := run(t, good, nil); s[IDGoodHistory].ID == "" {
		t.Fatalf("good: %v", s)
	}
	one := good
	one.Last = 100
	if s := run(t, one, nil); len(s) != 0 {
		t.Fatal("same day")
	}
	few := good
	few.Human = 2
	if s := run(t, few, nil); len(s) != 0 {
		t.Fatal("2 humans")
	}
	withBot := good
	withBot.Bot = 1
	if s := run(t, withBot, nil); s[IDGoodHistory].ID != "" {
		t.Fatal("bot in history")
	}
	if s := run(t, devhist.History{}, nil); len(s) != 0 {
		t.Fatal("empty history")
	}
}

func TestEmptyHashAndErrors(t *testing.T) {
	c := New(fake{h: devhist.History{Flagged: true}}, Config{})
	for _, rc := range []*signal.RequestContext{nil, {}, {Attrs: map[string]string{"device_hash": ""}}} {
		if s, err := c.Collect(context.Background(), rc); s != nil || err != nil {
			t.Fatal("empty hash must emit nothing")
		}
	}
	if s, err := New(nil, Config{}).Collect(context.Background(), &signal.RequestContext{Attrs: map[string]string{"device_hash": "x"}}); s != nil || err != nil {
		t.Fatal("nil lookuper")
	}
	_, err := New(fake{err: errors.New("down")}, Config{}).Collect(context.Background(), &signal.RequestContext{Attrs: map[string]string{"device_hash": "x"}})
	if err == nil {
		t.Fatal("expected error")
	}
	if c.Name() != "l4history" || c.Layer() != signal.LayerDevice || len(c.Defs()) != 4 || len(Defs()) != 4 ||
		!signal.RunsIn(c, signal.PhaseSensor) || signal.RunsIn(c, signal.PhaseRequest) {
		t.Fatal("meta")
	}
}

// End to end with miniredis and the engine: signals never exceed the FP limits.
func TestWithStoreAndEngine(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	st := devhist.New(rdb, devhist.Config{})
	ctx := context.Background()
	for i := 0; i < 8; i++ {
		_ = st.Observe(ctx, "dh", string(rune('a'+i)), devhist.VerdictBot)
	}
	e, err := engine.New(engine.Config{}, nil, New(st, Config{}))
	if err != nil {
		t.Fatal(err)
	}
	rc := &signal.RequestContext{Phase: signal.PhaseSensor, IPHash: "a", Attrs: map[string]string{"device_hash": "dh"}}
	d := e.Decide(ctx, rc, engine.Policy{Mode: engine.ModeBalanced})
	got := map[string]bool{}
	for _, c := range d.Contributions {
		got[c.SignalID] = true
	}
	if !got[IDBadHistory] || !got[IDManyIPs] || d.VetoedBy != "" || d.Risk >= 80 {
		t.Fatalf("%+v", d)
	}
	// Empty hash -> no signals at all.
	rc.Attrs = nil
	if d := e.Decide(ctx, rc, engine.Policy{}); len(d.Contributions) != 0 {
		t.Fatal("signals without device hash")
	}
}

// Fix 12: trust is withheld for low-entropy hashes and hashes seen from many networks.
func TestGoodHistoryNotInheritedByLowEntropyOrRoamingHashes(t *testing.T) {
	good := devhist.History{Known: true, Human: 5, N: 5, First: 0, Last: 200000, IPs24h: 1}
	if s := run(t, good, nil); s[IDGoodHistory].ID == "" {
		t.Fatalf("baseline must be trusted: %v", s)
	}
	for name, mut := range map[string]func(*signal.RequestContext){
		"ios":        func(rc *signal.RequestContext) { rc.Enrich.Device.OS = "ios" },
		"macos":      func(rc *signal.RequestContext) { rc.Enrich.Device.OS = "macos" },
		"safari":     func(rc *signal.RequestContext) { rc.Enrich.Device.Browser = "safari" },
		"ios-chrome": func(rc *signal.RequestContext) { rc.Enrich.Device.OS, rc.Enrich.Device.Browser = "ios", "chrome" },
		"mac-chrome": func(rc *signal.RequestContext) { rc.Enrich.Device.OS, rc.Enrich.Device.Browser = "macos", "chrome" },
	} {
		if s := run(t, good, mut); s[IDGoodHistory].ID != "" {
			t.Errorf("%s: low-entropy hash must not earn good_history: %v", name, s)
		}
	}
	many := good
	many.IPs24h = 4 // seen from > 3 networks (but below the many_ips limit)
	if s := run(t, many, nil); s[IDGoodHistory].ID != "" || s[IDManyIPs].ID != "" {
		t.Fatalf("roaming hash: %v", s)
	}
	three := good
	three.IPs24h = 3
	if s := run(t, three, nil); s[IDGoodHistory].ID == "" {
		t.Fatalf("3 networks still trusted: %v", s)
	}
}
