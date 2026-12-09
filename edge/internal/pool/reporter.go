package pool

import (
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	dpool "antibot/decision/pool"
)

// EnsureStream creates or updates the AB_POOL stream (7 days).
func EnsureStream(ctx context.Context, js jetstream.JetStream) error {
	_, err := js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
		Name: dpool.Stream, Subjects: []string{dpool.Subject}, MaxAge: dpool.TTL, Storage: jetstream.FileStorage,
	})
	return err
}

// ReporterOptions configures a Reporter.
type ReporterOptions struct {
	Conn         *nats.Conn // shared NATS connection (the events publisher's)
	Key          []byte     // AB_POOL_KEY
	Modes        *Modes
	MaxPerOrgMin int // local per-org cap (default 600)
	QueueSize    int // default 4096
	Log          *slog.Logger
	Now          func() time.Time
}

// Reporter turns final verdict observations into PoolReports. Observe never blocks
// the request path: it enqueues to a bounded channel (dropping when full) and a
// worker checks the org mode, applies the exclusions, de-duplicates, rate-limits
// and publishes asynchronously to JetStream.
type Reporter struct {
	opt     ReporterOptions
	js      jetstream.JetStream
	queue   chan dpool.Observation
	stop    chan struct{}
	done    chan struct{}
	once    sync.Once
	dropped atomic.Uint64
	sent    atomic.Uint64
	ensured bool

	seen   map[string]int64 // kind+poolId+org -> unix ms of the last report (dedupe)
	minute map[string]int   // orgTag -> reports in the current minute
	curMin int64
}

const dedupeWindow = 10 * time.Minute

// NewReporter starts the worker.
func NewReporter(opt ReporterOptions) (*Reporter, error) {
	if opt.MaxPerOrgMin <= 0 {
		opt.MaxPerOrgMin = 600
	}
	if opt.QueueSize <= 0 {
		opt.QueueSize = 4096
	}
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	js, err := jetstream.New(opt.Conn, jetstream.WithPublishAsyncMaxPending(2048))
	if err != nil {
		return nil, err
	}
	r := &Reporter{opt: opt, js: js, queue: make(chan dpool.Observation, opt.QueueSize),
		stop: make(chan struct{}), done: make(chan struct{}), seen: map[string]int64{}, minute: map[string]int{}}
	go r.run()
	return r, nil
}

// Observe enqueues a final-verdict observation. It never blocks.
func (r *Reporter) Observe(o dpool.Observation) {
	if r == nil {
		return
	}
	select {
	case r.queue <- o:
	default:
		r.dropped.Add(1)
	}
}

// Sent returns the number of reports handed to JetStream.
func (r *Reporter) Sent() uint64 { return r.sent.Load() }

// Dropped returns the number of observations/reports dropped.
func (r *Reporter) Dropped() uint64 { return r.dropped.Load() }

// Close drains the queue and stops the worker.
func (r *Reporter) Close(ctx context.Context) {
	r.once.Do(func() { close(r.stop) })
	select {
	case <-r.done:
	case <-ctx.Done():
	}
	select {
	case <-r.js.PublishAsyncComplete():
	case <-ctx.Done():
	}
}

func (r *Reporter) run() {
	defer close(r.done)
	for {
		select {
		case o := <-r.queue:
			r.handle(o)
		case <-r.stop:
			for {
				select {
				case o := <-r.queue:
					r.handle(o)
				default:
					return
				}
			}
		}
	}
}

func (r *Reporter) handle(o dpool.Observation) {
	now := r.opt.Now()
	reports := dpool.Build(r.opt.Key, o, now)
	if len(reports) == 0 {
		return
	}
	if r.opt.Modes.Mode(context.Background(), o.OrgID) != dpool.ModeContribute {
		return // only an explicit opt-in shares anything
	}
	if m := now.Unix() / 60; m != r.curMin {
		r.curMin, r.minute = m, map[string]int{}
	}
	if len(r.seen) > 50_000 {
		r.seen = map[string]int64{}
	}
	if !r.ensured {
		cctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		err := EnsureStream(cctx, r.js)
		cancel()
		if err != nil {
			r.dropped.Add(uint64(len(reports)))
			return
		}
		r.ensured = true
	}
	for _, rep := range reports {
		k := rep.Kind + rep.H + rep.O
		if last, ok := r.seen[k]; ok && now.UnixMilli()-last < dedupeWindow.Milliseconds() {
			continue
		}
		if r.minute[rep.O] >= r.opt.MaxPerOrgMin {
			r.dropped.Add(1)
			continue
		}
		data, err := json.Marshal(rep)
		if err != nil {
			continue
		}
		if _, err := r.js.PublishAsync(dpool.Subject, data); err != nil {
			r.dropped.Add(1)
			continue
		}
		r.seen[k] = now.UnixMilli()
		r.minute[rep.O]++
		r.sent.Add(1)
	}
}
