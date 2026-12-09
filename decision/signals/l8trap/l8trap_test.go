package l8trap

import (
	"context"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"antibot/decision/signal"
)

func setup(t *testing.T) (signal.Collector, *miniredis.Miniredis) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { rdb.Close() })
	return New(rdb), mr
}

func run(t *testing.T, c signal.Collector, ph signal.Phase, attrs map[string]string, mut func(*signal.RequestContext)) map[string]signal.Signal {
	t.Helper()
	rc := &signal.RequestContext{Phase: ph, IPHash: "iph", Attrs: attrs}
	if mut != nil {
		mut(rc)
	}
	s, err := c.Collect(context.Background(), rc)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]signal.Signal{}
	for _, x := range s {
		m[x.ID] = x
	}
	return m
}

func TestCleanVisitor(t *testing.T) {
	c, _ := setup(t)
	for _, ph := range []signal.Phase{signal.PhaseRequest, signal.PhaseSensor, signal.PhaseChallenge, signal.PhaseBeacon} {
		if s := run(t, c, ph, map[string]string{"device_id": "d", "kid": "k", "key_status": "ok"}, nil); len(s) != 0 {
			t.Fatalf("%s: %v", ph, s)
		}
	}
}

func TestFlagsInAllPhases(t *testing.T) {
	c, mr := setup(t)
	mr.Set("ab:hp:d:dev1", "1")
	mr.Set("ab:hp:k:kid1", "1")
	mr.Set("ab:hp:i:ipbad", "1")
	mr.Set("ab:decoy:d:dev2", "1")
	for _, ph := range []signal.Phase{signal.PhaseRequest, signal.PhaseSensor, signal.PhaseChallenge, signal.PhaseBeacon} {
		s := run(t, c, ph, map[string]string{"device_id": "dev1"}, nil)
		if x := s[IDHoneypot]; x.Veto != signal.VetoBot || x.Score != 1 {
			t.Fatalf("%s device honeypot: %v", ph, s)
		}
		if _, ok := run(t, c, ph, map[string]string{"kid": "kid1", "key_status": "ok"}, nil)[IDHoneypot]; !ok {
			t.Fatalf("%s key honeypot", ph)
		}
		if _, ok := run(t, c, ph, nil, func(rc *signal.RequestContext) { rc.IPHash = "ipbad" })[IDHoneypot]; !ok {
			t.Fatalf("%s ip honeypot", ph)
		}
		if s := run(t, c, ph, map[string]string{"device_id": "dev2"}, nil); s[IDDecoy].Veto != signal.VetoBot || len(s) != 1 {
			t.Fatalf("%s decoy: %v", ph, s)
		}
	}
	// Several sources for one fact emit a single honeypot signal; decoy and honeypot are independent.
	mr.Set("ab:decoy:d:dev1", "1")
	if s := run(t, c, signal.PhaseSensor, map[string]string{"device_id": "dev1", "kid": "kid1", "key_status": "ok"}, nil); len(s) != 2 {
		t.Fatalf("%v", s)
	}
}

func TestIPFlagIgnoredForMobileAndPrivate(t *testing.T) {
	c, mr := setup(t)
	mr.Set("ab:hp:i:iph", "1")
	for _, mut := range []func(*signal.RequestContext){
		func(rc *signal.RequestContext) { rc.Enrich.ASNClass = "mobile" },
		func(rc *signal.RequestContext) { rc.Enrich.IsPrivate = true },
	} {
		if s := run(t, c, signal.PhaseRequest, nil, mut); len(s) != 0 {
			t.Fatalf("%v", s)
		}
	}
	if s := run(t, c, signal.PhaseRequest, nil, nil); len(s) != 1 {
		t.Fatal("residential IP flag must apply")
	}
}

func TestInvalidKeyKidIgnored(t *testing.T) {
	c, mr := setup(t)
	mr.Set("ab:hp:k:forged", "1")
	if s := run(t, c, signal.PhaseSensor, map[string]string{"kid": "forged", "key_status": "invalid"}, func(rc *signal.RequestContext) { rc.IPHash = "" }); len(s) != 0 {
		t.Fatalf("%v", s)
	}
}

func TestCanary(t *testing.T) {
	c, _ := setup(t)
	s := run(t, c, signal.PhaseRequest, map[string]string{"canary": "1"}, nil)
	if x := s[IDCanary]; x.Veto != signal.VetoBot || x.Category != signal.CatAutomationTool {
		t.Fatalf("%v", s)
	}
	if s := run(t, c, signal.PhaseRequest, map[string]string{"canary": "0"}, nil); len(s) != 0 {
		t.Fatal(s)
	}
	if s := run(t, c, signal.PhaseSensor, map[string]string{"canary": "1"}, nil); len(s) != 0 {
		t.Fatalf("canary is a request-phase fact: %v", s)
	}
	if s, _ := New(nil).Collect(context.Background(), &signal.RequestContext{Attrs: map[string]string{"canary": "1"}}); len(s) != 1 {
		t.Fatal("canary works without redis")
	}
}

func TestRedisError(t *testing.T) {
	c, mr := setup(t)
	mr.Close()
	rc := &signal.RequestContext{Attrs: map[string]string{"device_id": "d"}}
	if _, err := c.Collect(context.Background(), rc); err == nil {
		t.Fatal("expected collector error")
	}
	rc.Attrs["canary"] = "1"
	if s, err := c.Collect(context.Background(), rc); err != nil || len(s) != 1 {
		t.Fatalf("canary decides even when redis is down: %v %v", s, err)
	}
	if signal.IsInline(c) || !signal.RunsIn(c, signal.PhaseBeacon) || !signal.RunsIn(c, signal.PhaseRequest) {
		t.Fatal("meta")
	}
}
