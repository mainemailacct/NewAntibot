package telemetry

import (
	"context"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"antibot/decision/engine"
	"antibot/decision/signal"
)

// Engine wraps inner so each Decide runs in a `decision` span (attr ab.phase, ab.org_id, ab.action,
// ab.risk_bucket; the same attributes are copied to the enclosing edge.request span). With tracing off it
// returns inner unchanged. The decision's traceparent is remembered under rc.RequestID for the NATS event.
func (t *Telemetry) Engine(inner engine.Engine) engine.Engine {
	if !t.Enabled() {
		return inner
	}
	return &tracedEngine{t: t, inner: inner}
}

type tracedEngine struct {
	t     *Telemetry
	inner engine.Engine
}

func (e *tracedEngine) Decide(ctx context.Context, rc *signal.RequestContext, p engine.Policy) engine.Decision {
	phase := string(rc.Phase)
	if phase == "" {
		phase = string(signal.PhaseRequest)
	}
	root, _ := ctx.Value(rootKey{}).(trace.Span)
	ctx, span := e.t.tracer.Start(ctx, "decision", trace.WithAttributes(attribute.String("ab.phase", phase)))
	d := e.inner.Decide(ctx, rc, p)
	if span.IsRecording() {
		setAttrs(span, rc.OrgID, phase, string(d.Action), d.Risk)
		if root != nil && root.IsRecording() {
			setAttrs(root, rc.OrgID, phase, string(d.Action), d.Risk)
		}
		if len(d.Degraded) > 0 {
			span.SetAttributes(attribute.Int("ab.degraded_collectors", len(d.Degraded)))
		}
	}
	if sc := span.SpanContext(); sc.IsSampled() && rc.RequestID != "" {
		e.t.tps.put(rc.RequestID, formatTraceparent(sc))
	}
	span.End()
	return d
}

func formatTraceparent(sc trace.SpanContext) string {
	c := propagation.MapCarrier{}
	propagation.TraceContext{}.Inject(trace.ContextWithSpanContext(context.Background(), sc), c)
	return c["traceparent"]
}

// SpanObserver returns the engine hook that emits one span per I/O collector (nil when tracing is off).
func (t *Telemetry) SpanObserver() engine.SpanObserver {
	if !t.Enabled() {
		return nil
	}
	return spanObserver{t}
}

type spanObserver struct{ t *Telemetry }

func (o spanObserver) CollectorSpan(ctx context.Context, name string, d time.Duration, err error) {
	if !trace.SpanFromContext(ctx).IsRecording() {
		return
	}
	_, s := o.t.tracer.Start(ctx, "collector."+name, trace.WithTimestamp(time.Now().Add(-d)),
		trace.WithAttributes(attribute.String("ab.collector", name)))
	if err != nil {
		s.SetStatus(codes.Error, "collector failed or timed out")
	}
	s.End()
}

// Traceparent returns (and forgets) the W3C traceparent of the sampled decision made for requestID, or "".
// The events publisher stamps it on the NATS message so ingest spans link to the edge span.
func (t *Telemetry) Traceparent(requestID string) string {
	if !t.Enabled() {
		return ""
	}
	return t.tps.take(requestID)
}

// traceparents is a small bounded id -> traceparent map; entries older than tpTTL are swept when it is
// full, so a request whose event is never published cannot leak.
type traceparents struct {
	mu sync.Mutex
	m  map[string]tpEntry
}

type tpEntry struct {
	v  string
	at time.Time
}

const (
	tpMax = 50_000
	tpTTL = time.Minute
)

func newTraceparents() *traceparents { return &traceparents{m: make(map[string]tpEntry)} }

func (s *traceparents) put(id, v string) {
	now := time.Now()
	s.mu.Lock()
	if len(s.m) >= tpMax {
		for k, e := range s.m {
			if now.Sub(e.at) > tpTTL {
				delete(s.m, k)
			}
		}
		if len(s.m) >= tpMax {
			s.mu.Unlock()
			return
		}
	}
	s.m[id] = tpEntry{v, now}
	s.mu.Unlock()
}

func (s *traceparents) take(id string) string {
	s.mu.Lock()
	e, ok := s.m[id]
	if ok {
		delete(s.m, id)
	}
	s.mu.Unlock()
	if !ok {
		return ""
	}
	return e.v
}
