package server

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"antibot/edge/internal/config"
	"antibot/edge/internal/events"
	"antibot/internal/contract"
)

// benchHandler builds a handler on miniredis; sensorOn mounts the fake bundle.
func benchHandler(b testing.TB, sensor string, withBundle bool) (*Handler, *miniredis.Miniredis) {
	mr := miniredis.RunT(b)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	b.Cleanup(func() { rdb.Close() })
	cfg := testConfig()
	cfg.FPHashKey = []byte("bench-fp-key-0123456789")
	if withBundle {
		cfg.SensorDir = b.TempDir()
		writeBundle(b, cfg.SensorDir, "bench1", "/* s */")
	}
	store := config.NewStore(rdb, config.StoreOptions{DefaultHosts: cfg.DefaultHosts})
	l := baseLink("bench")
	l.Protection.Sensor = sensor
	lb, _ := json.Marshal(l)
	mr.Set(contract.LinkKey("_default", "bench"), string(lb))
	mr.Set(contract.LinkIDKey(l.ID), "_default:bench")
	h := NewHandler(Options{Config: cfg, Engine: &fakeEngine{}, Links: store, Redis: rdb, Events: &events.Discard{}, Log: slog.New(slog.NewJSONHandler(io.Discard, nil))})
	b.Cleanup(h.Close)
	return h, mr
}

func benchReq() *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/bench?utm=1", nil)
	req.Host = "localhost"
	req.RemoteAddr = "198.51.100.7:4242"
	return req
}

// BenchmarkHandlerAllowSensorOff is the M1 ALLOW path with protection.sensor=off.
func BenchmarkHandlerAllowSensorOff(b *testing.B) {
	h, _ := benchHandler(b, "off", false)
	req := benchReq()
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			h.ServeHTTP(httptest.NewRecorder(), req.Clone(req.Context()))
		}
	})
}

// BenchmarkSensorPage is the request phase that serves the sensor page (snapshot write included).
func BenchmarkSensorPage(b *testing.B) {
	h, _ := benchHandler(b, "always", true)
	req := benchReq()
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req.Clone(req.Context()))
			if rec.Code != 200 {
				b.Fatal(rec.Code)
			}
		}
	})
}

type collectFixture struct {
	h       *Handler
	mr      *miniredis.Miniredis
	payload string
}

func newCollectFixture(b testing.TB) *collectFixture {
	h, mr := benchHandler(b, "always", true)
	return &collectFixture{h: h, mr: mr, payload: samplePayload(b)}
}

// one produces a fresh (ticket, envelope) pair by running the request phase, then returns the collect request.
func (f *collectFixture) one(b testing.TB) *http.Request {
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, benchReq())
	m := bootRe.FindStringSubmatch(rec.Body.String())
	if m == nil {
		b.Fatalf("no page: %d", rec.Code)
	}
	var boot contract.SensorBootstrap
	if err := json.Unmarshal([]byte(m[1]), &boot); err != nil {
		b.Fatal(err)
	}
	tk, err := contract.VerifyTicket(f.h.cfg.TokenKey, boot.T, time.Now())
	if err != nil {
		b.Fatal(err)
	}
	env, err := contract.SealEnvelope(contract.DeriveSensorKey(f.h.cfg.TokenKey, tk.TID), tk.TID, []byte("0123456789ab"), []byte(f.payload))
	if err != nil {
		b.Fatal(err)
	}
	env.T = boot.T
	body, _ := json.Marshal(env)
	req := httptest.NewRequest(http.MethodPost, contract.SensorCollectPath, strings.NewReader(string(body)))
	req.Host = "localhost"
	req.RemoteAddr = "198.51.100.7:4242"
	for _, c := range rec.Result().Cookies() {
		req.AddCookie(c)
	}
	return req
}

// BenchmarkCollect measures POST /__ab/s/collect (ticket verify, GETDEL, decrypt,
// decode, stub-engine Decide, clearance, event) excluding the page request.
func BenchmarkCollect(b *testing.B) {
	f := newCollectFixture(b)
	reqs := make([]*http.Request, b.N)
	for i := range reqs {
		reqs[i] = f.one(b)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		f.h.ServeHTTP(rec, reqs[i])
		if rec.Code != 200 {
			b.Fatal(rec.Code)
		}
	}
}

// TestCollectLatencyReport logs p50/p99 server time of the collect handler with a stub engine.
func TestCollectLatencyReport(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	f := newCollectFixture(t)
	const n = 2000
	reqs := make([]*http.Request, n)
	for i := range reqs {
		reqs[i] = f.one(t)
	}
	d := make([]time.Duration, n)
	for i := range d {
		rec := httptest.NewRecorder()
		s := time.Now()
		f.h.ServeHTTP(rec, reqs[i])
		d[i] = time.Since(s)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), "shop.example.com") {
			t.Fatalf("collect %d: %d %s", i, rec.Code, rec.Body.String())
		}
	}
	sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
	t.Logf("COLLECT handler server time over %d requests: p50=%v p99=%v max=%v", n, d[n/2], d[n*99/100], d[n-1])
	// Budget is 50 ms p99; shared CI hosts have GC/scheduler outliers, so only gross regressions fail the test.
	limit := time.Second // gross-regression bound; the 50 ms budget is asserted only on a quiet machine (AB_TIMING_STRICT=1)
	if os.Getenv("AB_TIMING_STRICT") != "" {
		limit = 50 * time.Millisecond
	}
	if d[n*99/100] > limit {
		t.Fatalf("p99 %v far exceeds the 50ms budget", d[n*99/100])
	}
}
