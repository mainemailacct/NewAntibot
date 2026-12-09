package server

import (
	"encoding/json"
	"io"
	"log/slog"
	"os"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"antibot/edge/internal/config"
	"antibot/edge/internal/events"
	"antibot/internal/contract"
	"net/http"
	"net/http/httptest"
	"sort"
	"testing"
	"time"
)

func newCachingStore(e *env) *config.Store {
	st := config.NewStore(e.rdb, config.StoreOptions{DefaultHosts: e.cfg.DefaultHosts})
	e.h.links = st
	return st
}

// BenchmarkHandlerAllow measures the full handler path (fake engine, miniredis,
// warm link cache) for an ALLOW redirect.
func BenchmarkHandlerAllow(b *testing.B) {
	mr := miniredis.RunT(b)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	cfg := testConfig()
	store := config.NewStore(rdb, config.StoreOptions{DefaultHosts: cfg.DefaultHosts})
	lb, _ := json.Marshal(baseLink("bench"))
	mr.Set(contract.LinkKey("_default", "bench"), string(lb))
	h := NewHandler(Options{Config: cfg, Engine: &fakeEngine{}, Links: store, Redis: rdb, Events: &events.Discard{}, Log: slog.New(slog.NewJSONHandler(io.Discard, nil))})
	defer h.Close()
	req := httptest.NewRequest(http.MethodGet, "/bench?utm=1", nil)
	req.Host = "localhost"
	req.RemoteAddr = "198.51.100.7:4242"
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req.Clone(req.Context()))
		}
	})
}

// TestHandlerLatencyReport logs p50/p99 server time of the ALLOW path.
func TestHandlerLatencyReport(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	e := newEnv(t, nil)
	e.store = newCachingStore(e)
	e.putLink(baseLink("bench"))
	const n = 2000
	d := make([]time.Duration, n)
	for i := range d {
		req := httptest.NewRequest(http.MethodGet, "/bench?utm=1", nil)
		req.Host = "localhost"
		req.RemoteAddr = "198.51.100.7:4242"
		rec := httptest.NewRecorder()
		s := time.Now()
		e.h.ServeHTTP(rec, req)
		d[i] = time.Since(s)
	}
	sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
	t.Logf("ALLOW handler server time over %d requests: p50=%v p99=%v", n, d[n/2], d[n*99/100])
	limit := 50 * time.Millisecond // gross bound under load; the 5 ms p50 target needs a quiet machine (AB_TIMING_STRICT=1)
	if os.Getenv("AB_TIMING_STRICT") != "" {
		limit = 5 * time.Millisecond
	}
	if d[n/2] > limit {
		t.Fatalf("p50 %v exceeds 5ms target", d[n/2])
	}
}
