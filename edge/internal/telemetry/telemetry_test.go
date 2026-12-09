package telemetry

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"antibot/decision/engine"
	"antibot/decision/signal"
	"antibot/internal/contract"
)

type fakeEngine struct{ obs engine.SpanObserver }

func (f fakeEngine) Decide(ctx context.Context, rc *signal.RequestContext, p engine.Policy) engine.Decision {
	if f.obs != nil { // like the real engine: collector spans are reported with the Decide context
		f.obs.CollectorSpan(ctx, "l1ip", 2*time.Millisecond, errors.New("boom"))
	}
	return engine.Decision{Action: engine.ActionBlock, Risk: 93.5, Degraded: []string{"x"}}
}

func newTest(t *testing.T, ratio float64) (*Telemetry, *tracetest.SpanRecorder) {
	t.Helper()
	rec := tracetest.NewSpanRecorder()
	tel, err := newTelemetry(Config{ServiceName: "t", Sampler: "parentbased_traceidratio", Ratio: ratio}, nil, rec)
	if err != nil {
		t.Fatal(err)
	}
	return tel, rec
}

func TestDisabledIsInert(t *testing.T) {
	tel, err := Init(FromEnv(func(string) string { return "" }), nil)
	if err != nil || tel.Enabled() {
		t.Fatalf("expected disabled, err=%v", err)
	}
	called := 0
	h := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called++ })
	w := tel.Middleware(h)
	w.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
	if called != 1 {
		t.Fatal("handler not called")
	}
	e := fakeEngine{}
	if tel.Engine(e) != engine.Engine(e) || tel.SpanObserver() != nil || tel.Traceparent("x") != "" {
		t.Fatal("disabled telemetry must not wrap or record")
	}
	if err := tel.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestFromEnvDefaults(t *testing.T) {
	c := FromEnv(func(k string) string {
		return map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://c:4318", "OTEL_TRACES_SAMPLER_ARG": "0.5"}[k]
	})
	if c.Endpoint != "http://c:4318" || c.Ratio != 0.5 || c.Sampler != "parentbased_traceidratio" || c.ServiceName != "antibot-edge" {
		t.Fatalf("%+v", c)
	}
	if FromEnv(func(string) string { return "" }).Ratio != DefaultRatio {
		t.Fatal("default ratio")
	}
}

func TestSpanTree(t *testing.T) {
	tel, rec := newTest(t, 1)
	eng := tel.Engine(fakeEngine{obs: tel.SpanObserver()})
	h := tel.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := &signal.RequestContext{OrgID: "org1", RequestID: "req1", Phase: signal.PhaseSensor}
		dctx := r.Context()
		eng.Decide(dctx, rc, engine.Policy{})
	}))
	r := httptest.NewRequest("POST", contract.SensorCollectPath+"?secret=1", nil)
	r.Header.Set("Cookie", "sid=topsecret")
	r.Header.Set("User-Agent", "Mozilla/5.0 secret-ua")
	r.RemoteAddr = "203.0.113.9:1"
	h.ServeHTTP(httptest.NewRecorder(), r)

	spans := rec.Ended()
	names := map[string]sdktrace.ReadOnlySpan{}
	for _, s := range spans {
		names[s.Name()] = s
	}
	for _, n := range []string{"edge.request", "sensor.collect", "decision", "collector.l1ip"} {
		if names[n] == nil {
			t.Fatalf("missing span %s in %v", n, spans)
		}
	}
	if names["collector.l1ip"].Parent().SpanID() != names["decision"].SpanContext().SpanID() {
		t.Fatal("collector span must be a child of decision")
	}
	got := map[string]string{}
	for _, a := range names["edge.request"].Attributes() {
		got[string(a.Key)] = a.Value.Emit()
	}
	if got["ab.org_id"] != "org1" || got["ab.phase"] != "sensor" || got["ab.action"] != "BLOCK" || got["ab.risk_bucket"] != "9" {
		t.Fatalf("parent attrs %v", got)
	}
	for _, s := range spans {
		for _, a := range s.Attributes() {
			v := a.Value.Emit()
			for _, bad := range []string{"203.0.113", "secret", "Mozilla", "sid="} {
				if strings.Contains(v, bad) {
					t.Fatalf("PII in span %s attr %s=%s", s.Name(), a.Key, v)
				}
			}
		}
	}
	tp := tel.Traceparent("req1")
	d := names["decision"].SpanContext()
	if !strings.HasPrefix(tp, "00-"+d.TraceID().String()+"-"+d.SpanID().String()) {
		t.Fatalf("traceparent %q", tp)
	}
	if tel.Traceparent("req1") != "" {
		t.Fatal("traceparent must be consumed once")
	}
}

func TestRatioZeroRecordsNothing(t *testing.T) {
	tel, rec := newTest(t, 0)
	eng := tel.Engine(fakeEngine{})
	h := tel.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		eng.Decide(r.Context(), &signal.RequestContext{RequestID: "r"}, engine.Policy{})
		tel.SpanObserver().CollectorSpan(r.Context(), "c", time.Millisecond, nil)
	}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/x", nil))
	if len(rec.Ended()) != 0 || tel.Traceparent("r") != "" {
		t.Fatalf("ratio 0 exported %d spans", len(rec.Ended()))
	}
}

func TestInboundTraceparentIgnoredByDefault(t *testing.T) {
	tel, rec := newTest(t, 0)
	h := tel.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	r := httptest.NewRequest("GET", "/x", nil)
	r.Header.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	h.ServeHTTP(httptest.NewRecorder(), r)
	if len(rec.Ended()) != 0 {
		t.Fatal("visitor-supplied sampled flag must not force sampling")
	}
}

func TestRiskBucket(t *testing.T) {
	for in, want := range map[float64]int{-5: 0, 0: 0, 9.9: 0, 10: 1, 55: 5, 99.9: 9, 100: 9, 400: 9} {
		if RiskBucket(in) != want {
			t.Fatalf("%v -> %d", in, RiskBucket(in))
		}
	}
}
