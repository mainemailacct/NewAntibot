package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"antibot/decision/engine"
	"antibot/decision/signal"
	"antibot/edge/internal/config"
	"antibot/internal/contract"
)

// fakeEngine returns scripted decisions and records the request contexts.
type fakeEngine struct {
	mu     sync.Mutex
	fn     func(rc *signal.RequestContext, p engine.Policy) engine.Decision
	seen   []*signal.RequestContext
	policy []engine.Policy
}

func (f *fakeEngine) Decide(_ context.Context, rc *signal.RequestContext, p engine.Policy) engine.Decision {
	f.mu.Lock()
	f.seen = append(f.seen, rc)
	f.policy = append(f.policy, p)
	f.mu.Unlock()
	if f.fn != nil {
		return f.fn(rc, p)
	}
	return engine.Decision{Action: engine.ActionAllow, EngineVersion: "fake"}
}

func (f *fakeEngine) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.seen)
}

func (f *fakeEngine) last() *signal.RequestContext {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.seen) == 0 {
		return nil
	}
	return f.seen[len(f.seen)-1]
}

func decide(a engine.Action) func(*signal.RequestContext, engine.Policy) engine.Decision {
	return func(rc *signal.RequestContext, p engine.Policy) engine.Decision {
		return engine.Decision{RequestID: rc.RequestID, Action: a, Risk: 50, BotAction: p.BotAction, EngineVersion: "fake"}
	}
}

// sink collects events.
type sink struct {
	mu  sync.Mutex
	evs []*contract.DecisionEvent
}

func (s *sink) Publish(ev *contract.DecisionEvent) bool {
	s.mu.Lock()
	s.evs = append(s.evs, ev)
	s.mu.Unlock()
	return true
}
func (s *sink) Healthy() bool               { return true }
func (s *sink) Dropped() uint64             { return 0 }
func (s *sink) Close(context.Context) error { return nil }
func (s *sink) all() []*contract.DecisionEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*contract.DecisionEvent(nil), s.evs...)
}
func (s *sink) last(t *testing.T) *contract.DecisionEvent {
	t.Helper()
	e := s.all()
	if len(e) == 0 {
		t.Fatal("no events emitted")
	}
	return e[len(e)-1]
}

type env struct {
	t       *testing.T
	mr      *miniredis.Miniredis
	rdb     *redis.Client
	eng     *fakeEngine
	sink    *sink
	h       *Handler
	store   *config.Store
	cfg     *config.Config
	logbuf  *syncBuf
	now     time.Time
	mu      sync.Mutex
	lastDev *http.Cookie // __ab_id set by the last verify call (clearance v2 binds to it)
}

type syncBuf struct {
	mu sync.Mutex
	sb strings.Builder
}

func (b *syncBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sb.Write(p)
}
func (b *syncBuf) String() string { b.mu.Lock(); defer b.mu.Unlock(); return b.sb.String() }

func testConfig() *config.Config {
	return &config.Config{
		Env: "dev", IPHashKey: []byte("test-ip-hash-key"), TokenKey: []byte("test-token-key-0123456789"),
		DefaultHosts: []string{"localhost", "127.0.0.1"}, DefaultDecoyURL: "https://decoy.example/",
		CollectorTimeout: 25 * time.Millisecond, TarpitMax: 2,
	}
}

func newEnv(t *testing.T, mut func(*config.Config, *Options)) *env {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { rdb.Close() })
	e := &env{t: t, mr: mr, rdb: rdb, eng: &fakeEngine{}, sink: &sink{}, cfg: testConfig(), logbuf: &syncBuf{},
		now: time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)}
	log := slog.New(slog.NewJSONHandler(e.logbuf, nil))
	e.store = config.NewStore(rdb, config.StoreOptions{RedisTimeout: 5 * time.Second, DefaultHosts: e.cfg.DefaultHosts, Log: log, TTL: time.Millisecond, NegTTL: time.Millisecond})
	opt := Options{
		Engine: e.eng, Links: e.store, Redis: rdb, Events: e.sink, Log: log,
		Now:    func() time.Time { e.mu.Lock(); defer e.mu.Unlock(); return e.now },
		Tarpit: TarpitOptions{Interval: 2 * time.Millisecond, MaxDuration: 80 * time.Millisecond},
	}
	if mut != nil {
		mut(e.cfg, &opt)
	}
	opt.Config = e.cfg
	if opt.Links == nil {
		opt.Links = e.store
	}
	e.h = NewHandler(opt)
	t.Cleanup(e.h.Close)
	return e
}

func (e *env) advance(d time.Duration) { e.mu.Lock(); e.now = e.now.Add(d); e.mu.Unlock() }

func baseLink(slug string) *contract.LinkConfig {
	return &contract.LinkConfig{
		V: 1, ID: "link-" + slug, OrgID: "org-1", Host: "_default", Slug: slug,
		DestinationURL: "https://shop.example.com/p?aff=123", Status: "active",
		Protection: contract.Protection{Mode: "balanced", ChallengeType: "invisible", BotAction: "decoy"},
		ParamMode:  contract.ParamDestinationWins,
	}
}

func (e *env) putLink(l *contract.LinkConfig) {
	e.t.Helper()
	b, _ := json.Marshal(l)
	host := l.Host
	if host == "" {
		host = "_default"
	}
	e.mr.Set(contract.LinkKey(host, l.Slug), string(b))
	e.mr.Set(contract.LinkIDKey(l.ID), host+":"+l.Slug)
}

func (e *env) get(target string, mut ...func(*http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.Host = "localhost"
	req.RemoteAddr = "198.51.100.7:4242"
	for _, m := range mut {
		m(req)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

// getDecided is get for tests that read the engine's last request context: under heavy load a link lookup can hit
// its deadline and the request ends before Decide (T-050 flake), so the request is retried until the engine saw it.
func (e *env) getDecided(target string, mut ...func(*http.Request)) *httptest.ResponseRecorder {
	e.t.Helper()
	var rec *httptest.ResponseRecorder
	for i := 0; i < 5; i++ {
		before := e.eng.count()
		if rec = e.get(target, mut...); e.eng.count() > before {
			return rec
		}
	}
	e.t.Fatalf("request %s never reached the engine", target)
	return rec
}

func (e *env) post(path, body string, mut ...func(*http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Host = "localhost"
	req.RemoteAddr = "198.51.100.7:4242"
	for _, m := range mut {
		m(req)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

func body(r *httptest.ResponseRecorder) string { b, _ := io.ReadAll(r.Result().Body); return string(b) }

func cookieOf(r *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range r.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func eventually(t *testing.T, f func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if f() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition not met in time")
}
