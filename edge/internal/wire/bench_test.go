package wire_test

import (
	"context"
	"net/netip"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"antibot/decision/engine"
	"antibot/decision/signal"
	"antibot/edge/internal/wire"
)

// stub keeps the identity of a wired collector (name, layer, defs, phases,
// inline flag) but does no work, so the benchmarks below measure the engine
// with the production-sized registry and collector set without the Redis
// round trips of the real I/O collectors.
type stub struct {
	signal.Collector
	sigs []signal.Signal
}

func (s stub) Collect(context.Context, *signal.RequestContext) ([]signal.Signal, error) {
	return s.sigs, nil
}
func (s stub) Phases() []signal.Phase {
	if pc, ok := s.Collector.(signal.PhasedCollector); ok {
		return pc.Phases()
	}
	return []signal.Phase{signal.PhaseRequest}
}
func (s stub) Inline() bool { return signal.IsInline(s.Collector) }

func wired(b *testing.B) *wire.Wired {
	b.Helper()
	mr := miniredis.RunT(b)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	b.Cleanup(func() { rdb.Close() })
	w, err := wire.Build(context.Background(), wire.Deps{Redis: rdb, DataDir: b.TempDir(), Refresh: -1, BotAuthNoFetch: true})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(w.Close)
	return w
}

func stubEngine(b *testing.B, w *wire.Wired) engine.Engine {
	b.Helper()
	var cols []signal.Collector
	for _, c := range w.Collectors {
		var sigs []signal.Signal
		if ds := c.Defs(); len(ds) > 0 {
			sigs = []signal.Signal{{ID: ds[0].ID, Layer: ds[0].Layer, Score: 0.4, Confidence: 0.9}}
		}
		cols = append(cols, stub{Collector: c, sigs: sigs})
	}
	e, err := engine.NewWithOptions(engine.Config{Registry: signal.NewRegistry()}, nil, nil, cols...)
	if err != nil {
		b.Fatal(err)
	}
	return e
}

func benchRC() *signal.RequestContext {
	return &signal.RequestContext{RequestID: "r1", ClientIP: netip.MustParseAddr("203.0.113.9"), Attrs: map[string]string{}}
}

// BenchmarkDecide is a request-phase decision with every wired collector
// registered (collectors stubbed: engine and registry overhead only).
func BenchmarkDecide(b *testing.B) {
	e := stubEngine(b, wired(b))
	r, p, ctx := benchRC(), engine.Policy{Mode: engine.ModeBalanced}, context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e.Decide(ctx, r, p)
	}
}

// BenchmarkDecideSensorPhase is a sensor-phase decision (5 prior L1/L2 signals).
func BenchmarkDecideSensorPhase(b *testing.B) {
	e := stubEngine(b, wired(b))
	r, p, ctx := benchRC(), engine.Policy{Mode: engine.ModeBalanced}, context.Background()
	r.Phase = signal.PhaseSensor
	for _, id := range []string{"l1.ip.datacenter", "l1.ip.proxy", "l2.http.ua_mismatch", "l2.http.header_order", "l1.tls.ja4_unknown"} {
		r.Prior = append(r.Prior, signal.Signal{ID: id, Score: 0.5, Confidence: 0.9})
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e.Decide(ctx, r, p)
	}
}

// BenchmarkDecideRealCollectors runs the real collectors against miniredis
// (informational: dominated by the loopback Redis round trips).
func BenchmarkDecideRealCollectors(b *testing.B) {
	w := wired(b)
	e, err := engine.NewWithOptions(engine.Config{Registry: signal.NewRegistry()}, w.Enricher, nil, w.Collectors...)
	if err != nil {
		b.Fatal(err)
	}
	r, p, ctx := benchRC(), engine.Policy{Mode: engine.ModeBalanced}, context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e.Decide(ctx, r, p)
	}
}
