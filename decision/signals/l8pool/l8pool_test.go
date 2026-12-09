package l8pool

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"antibot/decision/pool"
	"antibot/decision/signal"
)

var key = []byte("pool-test-key-0123456789")

type env struct {
	rdb  *redis.Client
	mode map[string]string
	c    signal.Collector
}

func setup(t *testing.T) *env {
	mr := miniredis.RunT(t)
	e := &env{rdb: redis.NewClient(&redis.Options{Addr: mr.Addr()}), mode: map[string]string{}}
	t.Cleanup(func() { e.rdb.Close() })
	e.c = New(e.rdb, Config{Key: key, Mode: func(_ context.Context, o string) string {
		if m, ok := e.mode[o]; ok {
			return m
		}
		return pool.ModeConsume
	}})
	return e
}

func (e *env) flag(t *testing.T, org, kind, id string) {
	t.Helper()
	r := pool.Report{V: 1, Kind: kind, H: pool.PoolID(key, kind, id), O: pool.OrgTag(key, org), Sev: 2, TS: time.Now().UnixMilli()}
	if _, err := pool.Apply(context.Background(), e.rdb, r, time.Now(), 0); err != nil {
		t.Fatal(err)
	}
}

func (e *env) run(t *testing.T, org string, mut func(*signal.RequestContext)) []signal.Signal {
	rc := &signal.RequestContext{OrgID: org, IPHash: "iph", Phase: signal.PhaseRequest, Attrs: map[string]string{signal.AttrDeviceHash: "dev"}}
	if mut != nil {
		mut(rc)
	}
	s, err := e.c.Collect(context.Background(), rc)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestScoreFormula(t *testing.T) {
	for n, want := range map[int]float64{0: 0, 2: 0, 3: 1.0 / 3, 4: 2.0 / 3, 5: 1, 9: 1} {
		if math.Abs(Score(n)-want) > 1e-9 {
			t.Fatalf("n=%d %v", n, Score(n))
		}
	}
}

func TestThresholdOwnOrgAndConfidence(t *testing.T) {
	e := setup(t)
	e.flag(t, "a", pool.KindDevice, "dev")
	e.flag(t, "b", pool.KindDevice, "dev")
	if s := e.run(t, "c", nil); len(s) != 0 {
		t.Fatalf("n=2 must stay silent: %v", s)
	}
	e.flag(t, "d", pool.KindDevice, "dev")
	s := e.run(t, "c", nil)
	if len(s) != 1 || s[0].ID != IDFlagged || s[0].Veto != signal.VetoNone || s[0].Confidence != 0.8 ||
		math.Abs(s[0].Score-1.0/3) > 1e-9 || s[0].Evidence["pool_orgs"] != "3" {
		t.Fatalf("%+v", s)
	}
	// The requesting org's own report is excluded: org a sees only b and d.
	if s := e.run(t, "a", nil); len(s) != 0 {
		t.Fatalf("own tag counted: %v", s)
	}
	if Defs()[0].Veto != signal.VetoNone || Defs()[0].DefaultWeight != 1.5 {
		t.Fatal("def")
	}
}

func TestIPConfidenceAndUnion(t *testing.T) {
	e := setup(t)
	for _, o := range []string{"a", "b", "c"} {
		e.flag(t, o, pool.KindIP, "iph")
	}
	s := e.run(t, "x", func(rc *signal.RequestContext) { delete(rc.Attrs, signal.AttrDeviceHash) })
	if len(s) != 1 || s[0].Confidence != 0.6 {
		t.Fatalf("%+v", s)
	}
	// Distinct tags are counted across kinds; an org on two kinds counts once.
	e.flag(t, "a", pool.KindKid, "k1")
	e.flag(t, "d", pool.KindKid, "k1")
	s = e.run(t, "x", func(rc *signal.RequestContext) {
		rc.Attrs[signal.AttrKid], rc.Attrs[signal.AttrKeyStatus] = "k1", "ok"
	})
	if len(s) != 1 || s[0].Evidence["pool_orgs"] != "4" || s[0].Confidence != 0.8 {
		t.Fatalf("%+v", s)
	}
}

func TestGuardrails(t *testing.T) {
	e := setup(t)
	for _, o := range []string{"a", "b", "c"} {
		e.flag(t, o, pool.KindIP, "iph")
	}
	nodev := func(rc *signal.RequestContext) { delete(rc.Attrs, signal.AttrDeviceHash) }
	if len(e.run(t, "x", nodev)) != 1 {
		t.Fatal("baseline")
	}
	e.mode["off"] = pool.ModeOff
	e.mode["contrib"] = pool.ModeContribute
	if s := e.run(t, "off", nodev); len(s) != 0 {
		t.Fatal("off org must not read")
	}
	if s := e.run(t, "contrib", nodev); len(s) != 1 {
		t.Fatal("contribute reads")
	}
	for name, mut := range map[string]func(*signal.RequestContext){
		"mobile":   func(rc *signal.RequestContext) { nodev(rc); rc.Enrich.ASNClass = "mobile" },
		"private":  func(rc *signal.RequestContext) { nodev(rc); rc.Enrich.IsPrivate = true },
		"verified": func(rc *signal.RequestContext) { nodev(rc); rc.Prior = []signal.Signal{{ID: "l7.botauth.verified"}} },
		"noorg":    func(rc *signal.RequestContext) { nodev(rc); rc.OrgID = "" },
	} {
		if s := e.run(t, "x", mut); len(s) != 0 {
			t.Fatalf("%s: %v", name, s)
		}
	}
	// A forged key's kid is ignored.
	for _, o := range []string{"a", "b", "c"} {
		e.flag(t, o, pool.KindKid, "forged")
	}
	s := e.run(t, "x", func(rc *signal.RequestContext) {
		rc.IPHash = ""
		delete(rc.Attrs, signal.AttrDeviceHash)
		rc.Attrs[signal.AttrKid], rc.Attrs[signal.AttrKeyStatus] = "forged", signal.KeyInvalid
	})
	if len(s) != 0 {
		t.Fatal("forged kid")
	}
	if s, _ := New(e.rdb, Config{}).Collect(context.Background(), &signal.RequestContext{OrgID: "x", IPHash: "iph"}); len(s) != 0 {
		t.Fatal("no key")
	}
	if !signal.RunsIn(e.c, signal.PhaseSensor) || signal.RunsIn(e.c, signal.PhaseBeacon) || signal.IsInline(e.c) {
		t.Fatal("meta")
	}
}
