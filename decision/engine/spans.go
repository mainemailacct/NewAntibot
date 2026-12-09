package engine

import (
	"context"
	"time"
)

// SpanObserver is an optional tracing hook (architecture 17.4). It is called once per I/O collector
// (collectors that run inline never appear) after the collector finished, timed out or failed; the engine
// behaves identically with or without it. d is the collector's run time and the call happens right after
// it ended, so an implementation can reconstruct the span as [now-d, now]. Implementations must be fast
// and goroutine-safe.
type SpanObserver interface {
	CollectorSpan(ctx context.Context, name string, d time.Duration, err error)
}

// WithSpanObserver installs a SpanObserver (nil = none).
func WithSpanObserver(o SpanObserver) Option { return func(e *engine) { e.spans = o } }
