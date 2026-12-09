// Package telemetry is the edge's OpenTelemetry tracing (architecture 17.4).
//
// Tracing is fully off (no SDK, no exporter, no goroutines, handlers and engine returned unwrapped) unless
// OTEL_EXPORTER_OTLP_ENDPOINT or OTEL_EXPORTER_OTLP_TRACES_ENDPOINT is set. Spans: edge.request ->
// decision (attr ab.phase) -> one span per I/O collector, plus sensor.collect, challenge.verify and
// beacon.collect. Attributes are ab.org_id, ab.phase, ab.action, ab.risk_bucket (0-9) only: never IPs, user
// agents, cookies or tokens. Inbound traceparent headers from visitors are ignored (they would let the
// internet force sampling) unless AB_OTEL_TRUST_PARENT=1.
package telemetry

import (
	"context"
	"log/slog"
	"strconv"
	"strings"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

// DefaultRatio is the default sample ratio (architecture 17.4).
const DefaultRatio = 0.01

// Config is the tracing configuration, normally read with FromEnv.
type Config struct {
	Endpoint    string  // OTLP/HTTP endpoint; "" disables tracing
	ServiceName string  // OTEL_SERVICE_NAME (default antibot-edge)
	Sampler     string  // OTEL_TRACES_SAMPLER (default parentbased_traceidratio)
	Ratio       float64 // OTEL_TRACES_SAMPLER_ARG (default 0.01)
	TrustParent bool    // AB_OTEL_TRUST_PARENT
}

// FromEnv reads the standard OTEL_* variables through getenv.
func FromEnv(getenv func(string) string) Config {
	c := Config{
		Endpoint:    first(getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"), getenv("OTEL_EXPORTER_OTLP_ENDPOINT")),
		ServiceName: first(getenv("OTEL_SERVICE_NAME"), "antibot-edge"),
		Sampler:     strings.ToLower(first(getenv("OTEL_TRACES_SAMPLER"), "parentbased_traceidratio")),
		Ratio:       DefaultRatio,
		TrustParent: getenv("AB_OTEL_TRUST_PARENT") == "1",
	}
	if v, err := strconv.ParseFloat(getenv("OTEL_TRACES_SAMPLER_ARG"), 64); err == nil && v >= 0 && v <= 1 {
		c.Ratio = v
	}
	return c
}

func first(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// Telemetry owns the tracer provider. The zero value / Disabled() is a valid, fully inert instance.
type Telemetry struct {
	tp     *sdktrace.TracerProvider
	tracer trace.Tracer
	cfg    Config
	tps    *traceparents
}

// Disabled returns an inert Telemetry.
func Disabled() *Telemetry { return &Telemetry{} }

// Enabled reports whether spans are produced.
func (t *Telemetry) Enabled() bool { return t != nil && t.tracer != nil }

// Init builds the tracer provider and OTLP exporter. It returns the inert instance when cfg.Endpoint is empty.
func Init(cfg Config, log *slog.Logger) (*Telemetry, error) {
	if cfg.Endpoint == "" {
		return Disabled(), nil
	}
	return newTelemetry(cfg, log, nil)
}

// newTelemetry is shared with tests, which pass an in-memory span processor instead of an exporter.
func newTelemetry(cfg Config, log *slog.Logger, extra sdktrace.SpanProcessor) (*Telemetry, error) {
	opts := []sdktrace.TracerProviderOption{
		sdktrace.WithSampler(samplerFor(cfg)),
		sdktrace.WithResource(resource.NewSchemaless(attribute.String("service.name", cfg.ServiceName))),
	}
	if extra != nil {
		opts = append(opts, sdktrace.WithSpanProcessor(extra))
	} else {
		exp, err := otlptracehttp.New(context.Background()) // endpoint, headers, TLS: standard OTEL_EXPORTER_OTLP_* env
		if err != nil {
			return nil, err
		}
		opts = append(opts, sdktrace.WithBatcher(exp, sdktrace.WithMaxQueueSize(2048)))
	}
	tp := sdktrace.NewTracerProvider(opts...)
	if log != nil {
		log.Info("tracing enabled", "service", cfg.ServiceName, "sampler", cfg.Sampler, "ratio", cfg.Ratio)
	}
	return &Telemetry{tp: tp, tracer: tp.Tracer("antibot/edge"), cfg: cfg, tps: newTraceparents()}, nil
}

// NewWithExporter is Init with a caller-supplied exporter (benchmarks and tests); spans go through the
// same batching processor as the OTLP exporter.
func NewWithExporter(cfg Config, exp sdktrace.SpanExporter) *Telemetry {
	tp := sdktrace.NewTracerProvider(sdktrace.WithSampler(samplerFor(cfg)), sdktrace.WithBatcher(exp, sdktrace.WithMaxQueueSize(2048)))
	return &Telemetry{tp: tp, tracer: tp.Tracer("antibot/edge"), cfg: cfg, tps: newTraceparents()}
}

func samplerFor(c Config) sdktrace.Sampler {
	switch c.Sampler {
	case "always_on":
		return sdktrace.AlwaysSample()
	case "always_off":
		return sdktrace.NeverSample()
	case "traceidratio":
		return sdktrace.TraceIDRatioBased(c.Ratio)
	case "parentbased_always_on":
		return sdktrace.ParentBased(sdktrace.AlwaysSample())
	case "parentbased_always_off":
		return sdktrace.ParentBased(sdktrace.NeverSample())
	default:
		return sdktrace.ParentBased(sdktrace.TraceIDRatioBased(c.Ratio))
	}
}

// Shutdown flushes and stops the exporter.
func (t *Telemetry) Shutdown(ctx context.Context) error {
	if !t.Enabled() {
		return nil
	}
	return t.tp.Shutdown(ctx)
}
