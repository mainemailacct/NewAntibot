package server

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"antibot/decision/engine"
	"antibot/decision/signal"
	"antibot/edge/internal/wire"
)

// realPipeline swaps the scripted engine of e for the real wired decision
// pipeline (every collector, miniredis) and the real navigation recorder, and
// returns a log of the decisions taken.
func realPipeline(t *testing.T, e *env) *decisionLog {
	t.Helper()
	w, err := wire.Build(context.Background(), wire.Deps{Redis: e.rdb, DataDir: t.TempDir(), Refresh: -1, BotAuthNoFetch: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.Close)
	eng, err := engine.NewWithOptions(engine.Config{
		CollectorTimeout: 500 * time.Millisecond, SensorCollectorTimeout: 500 * time.Millisecond,
		Registry: signal.NewRegistry(), Version: "test",
	}, w.Enricher, nil, w.Collectors...)
	if err != nil {
		t.Fatal(err)
	}
	log := &decisionLog{}
	e.eng.fn = func(rc *signal.RequestContext, p engine.Policy) engine.Decision {
		d := eng.Decide(context.Background(), rc, p)
		log.add(d)
		return d
	}
	e.h.nav = w.Nav
	return log
}

type decisionLog struct {
	mu   sync.Mutex
	decs []engine.Decision
}

func (l *decisionLog) add(d engine.Decision) { l.mu.Lock(); l.decs = append(l.decs, d); l.mu.Unlock() }
func (l *decisionLog) last() engine.Decision {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.decs[len(l.decs)-1]
}

func hasSignal(d engine.Decision, id string) bool {
	for _, c := range d.Contributions {
		if c.SignalID == id {
			return true
		}
	}
	return false
}

// waitZCard waits for the asynchronous navigation write of the current request.
func waitZCard(t *testing.T, e *env, key string, n int) {
	t.Helper()
	for i := 0; i < 400; i++ {
		if m, err := e.mr.ZMembers(key); err == nil && len(m) >= n {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("%s never reached %d members", key, n)
}

// T-036a: a device that opens eight distinct links within a minute gets
// l8.nav.enumeration from the history the edge recorded after each request.
func TestEnumerationHistoryReachesDecision(t *testing.T) {
	e := newEnv(t, nil)
	log := realPipeline(t, e)
	for i := 0; i < 8; i++ {
		e.putLink(baseLink(fmt.Sprintf("enum%d", i)))
	}
	var dev *http.Cookie
	for i := 0; i < 8; i++ {
		rec := e.get(fmt.Sprintf("/enum%d", i), func(r *http.Request) {
			if dev != nil {
				r.AddCookie(dev)
			}
		})
		if c := cookieOf(rec, deviceCookie); c != nil {
			dev = c
		}
		if i < 7 {
			if hasSignal(log.last(), "l8.nav.enumeration") {
				t.Fatalf("enumeration fired too early at request %d", i)
			}
			waitZCard(t, e, "ab:nav:d:"+dev.Value, i+1)
		}
		e.advance(2 * time.Second)
	}
	if d := log.last(); !hasSignal(d, "l8.nav.enumeration") {
		t.Fatalf("no l8.nav.enumeration: %+v", d.Contributions)
	}
}

// Whitelisted requests are never recorded; unknown slugs record the 404 counter.
func TestNavRecordingRules(t *testing.T) {
	e := newEnv(t, nil)
	rec := &navRec{}
	e.h.nav = rec
	e.putLink(baseLink("a"))

	e.eng.fn = decide(engine.ActionWhitelist)
	e.get("/a")
	e.eng.fn = func(rc *signal.RequestContext, p engine.Policy) engine.Decision {
		return engine.Decision{Action: engine.ActionBlock, Category: signal.CatVerifiedAgent, BotAction: p.BotAction}
	}
	e.get("/a")
	e.eng.fn = decide(engine.ActionAllow)
	e.get("/missing")
	e.get("/a")
	rec.waitCalls(t, 3) // not-found Record + Record404 + allowed link Record
	if rec.links != 2 || rec.n404 != 1 {
		t.Fatalf("links=%d n404=%d", rec.links, rec.n404)
	}
	if rec.keys[0] == "link-a" && rec.keys[1] == "link-a" {
		t.Fatalf("whitelisted/verified request recorded: %v", rec.keys)
	}
	time.Sleep(50 * time.Millisecond)
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if rec.links != 2 || rec.n404 != 1 {
		t.Fatalf("late records: links=%d n404=%d keys=%v", rec.links, rec.n404, rec.keys)
	}
}

type navRec struct {
	mu          sync.Mutex
	links, n404 int
	keys        []string
}

func (n *navRec) Record(_ context.Context, _, key, _, _, _ string, _ time.Time) error {
	n.mu.Lock()
	n.links++
	n.keys = append(n.keys, key)
	n.mu.Unlock()
	return nil
}
func (n *navRec) Record404(context.Context, string) error {
	n.mu.Lock()
	n.n404++
	n.mu.Unlock()
	return nil
}
func (n *navRec) waitCalls(t *testing.T, want int) {
	t.Helper()
	for i := 0; i < 400; i++ {
		n.mu.Lock()
		got := n.links + n.n404
		n.mu.Unlock()
		if got >= want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("recorder calls < %d", want)
}
