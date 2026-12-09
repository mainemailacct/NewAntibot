package wire_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"

	"antibot/decision/engine"
	"antibot/edge/internal/telemetry"
)

type discardExporter struct{}

func (discardExporter) ExportSpans(context.Context, []sdktrace.ReadOnlySpan) error { return nil }
func (discardExporter) Shutdown(context.Context) error                             { return nil }

// BenchmarkDecideTracing compares Decide with tracing off, on at ratio 0 (budget: + 5 us over off) and at
// ratio 1.0 (spans exported to a discarding exporter). The decision runs inside an edge.request span as in
// production; the "off" case wraps nothing.
func BenchmarkDecideTracing(b *testing.B) {
	run := func(b *testing.B, tel *telemetry.Telemetry) {
		e := tel.Engine(stubEngine(b, wired(b)))
		h := tel.Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			e.Decide(r.Context(), benchRC(), engine.Policy{Mode: engine.ModeBalanced})
		}))
		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		w := httptest.NewRecorder()
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			h.ServeHTTP(w, req)
		}
		b.StopTimer()
		_ = tel.Shutdown(context.Background())
	}
	b.Run("off", func(b *testing.B) { run(b, telemetry.Disabled()) })
	b.Run("ratio0", func(b *testing.B) {
		run(b, telemetry.NewWithExporter(telemetry.Config{Sampler: "parentbased_traceidratio", Ratio: 0}, discardExporter{}))
	})
	b.Run("ratio1", func(b *testing.B) {
		run(b, telemetry.NewWithExporter(telemetry.Config{Sampler: "parentbased_traceidratio", Ratio: 1}, discardExporter{}))
	})
}
