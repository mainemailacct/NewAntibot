package telemetry

import (
	"context"
	"net/http"
	"strings"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"antibot/internal/contract"
)

// Middleware wraps h in an edge.request span (plus a sensor.collect, challenge.verify or beacon.collect child
// for those routes). With tracing off it returns h unchanged.
func (t *Telemetry) Middleware(h http.Handler) http.Handler {
	if !t.Enabled() {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		if t.cfg.TrustParent {
			ctx = propagation.TraceContext{}.Extract(ctx, propagation.HeaderCarrier(r.Header))
		}
		ctx, span := t.tracer.Start(ctx, "edge.request", trace.WithSpanKind(trace.SpanKindServer))
		defer span.End()
		ctx = context.WithValue(ctx, rootKey{}, span)
		if sub := subSpanName(r.URL.Path); sub != "" {
			var s2 trace.Span
			ctx, s2 = t.tracer.Start(ctx, sub)
			defer s2.End()
		}
		h.ServeHTTP(w, r.WithContext(ctx))
	})
}

// rootKey carries the edge.request span so the decision attributes can be copied onto it.
type rootKey struct{}

func subSpanName(path string) string {
	switch {
	case path == contract.SensorCollectPath:
		return "sensor.collect"
	case path == contract.BeaconCollectPath:
		return "beacon.collect"
	case strings.HasPrefix(path, contract.ChallengePrefix) && strings.HasSuffix(path, "/verify"):
		return "challenge.verify"
	}
	return ""
}

// setAttrs sets the allowed attributes on span (never PII).
func setAttrs(span trace.Span, org, phase, action string, risk float64) {
	span.SetAttributes(
		attribute.String("ab.org_id", org),
		attribute.String("ab.phase", phase),
		attribute.String("ab.action", action),
		attribute.Int("ab.risk_bucket", RiskBucket(risk)),
	)
}

// RiskBucket maps a 0..100 risk to 0..9.
func RiskBucket(risk float64) int {
	b := int(risk / 10)
	if b < 0 {
		return 0
	}
	if b > 9 {
		return 9
	}
	return b
}
