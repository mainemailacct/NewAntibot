// Package events publishes decision events to NATS JetStream without ever
// blocking the request path (architecture §10).
package events

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"antibot/internal/contract"
)

// Sink accepts decision events. Implementations must never block.
type Sink interface {
	// Publish enqueues ev; it returns false when the event was dropped.
	Publish(ev *contract.DecisionEvent) bool
	// Healthy reports whether the transport is currently connected.
	Healthy() bool
	// Dropped returns the number of events dropped so far.
	Dropped() uint64
	// Close flushes queued events (bounded by ctx) and releases resources.
	Close(ctx context.Context) error
}

// Options configures a Publisher.
type Options struct {
	URL       string
	QueueSize int           // default 10_000
	BatchSize int           // max events handed to JetStream per wake-up (default 256)
	MaxAge    time.Duration // stream retention (default 24h)
	OnDrop    func()        // called for every dropped event
	// Traceparent, when set, returns the W3C traceparent to stamp on the NATS message of the event with
	// this request id ("" = none), so consumer spans link to the edge span (architecture 17.4).
	Traceparent func(requestID string) string
	Log         *slog.Logger
	ConnectOpt  []nats.Option
}

// Publisher is the JetStream async publisher.
type Publisher struct {
	opt     Options
	nc      *nats.Conn
	js      jetstream.JetStream
	queue   chan *contract.DecisionEvent
	dropped atomic.Uint64
	closed  atomic.Bool
	done    chan struct{}
	stop    chan struct{}
	ensured bool
	once    sync.Once
}

// NewPublisher connects to NATS (retrying in the background if it is down) and
// starts the publishing worker. The AB_EVENTS stream is created/updated as soon
// as the server is reachable.
func NewPublisher(opt Options) (*Publisher, error) {
	if opt.QueueSize <= 0 {
		opt.QueueSize = 10_000
	}
	if opt.BatchSize <= 0 {
		opt.BatchSize = 256
	}
	if opt.MaxAge <= 0 {
		opt.MaxAge = 24 * time.Hour
	}
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	opts := append([]nats.Option{
		nats.Name("antibot-edge"),
		nats.RetryOnFailedConnect(true),
		nats.MaxReconnects(-1),
		nats.ReconnectWait(time.Second),
		nats.Timeout(2 * time.Second),
	}, opt.ConnectOpt...)
	nc, err := nats.Connect(opt.URL, opts...)
	if err != nil {
		return nil, fmt.Errorf("nats connect: %w", err)
	}
	js, err := jetstream.New(nc, jetstream.WithPublishAsyncMaxPending(4096))
	if err != nil {
		nc.Close()
		return nil, fmt.Errorf("jetstream: %w", err)
	}
	p := &Publisher{opt: opt, nc: nc, js: js, queue: make(chan *contract.DecisionEvent, opt.QueueSize), done: make(chan struct{}), stop: make(chan struct{})}
	go p.run()
	return p, nil
}

// EnsureStream creates or updates the AB_EVENTS stream.
func EnsureStream(ctx context.Context, js jetstream.JetStream, maxAge time.Duration) error {
	_, err := js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
		Name:     contract.EventsStream,
		Subjects: []string{contract.EventsSubjects},
		MaxAge:   maxAge,
		Storage:  jetstream.FileStorage,
	})
	return err
}

// Publish implements Sink.
func (p *Publisher) Publish(ev *contract.DecisionEvent) bool {
	if p.closed.Load() {
		return p.drop()
	}
	select {
	case p.queue <- ev:
		return true
	default:
		return p.drop()
	}
}

// PublishConversion publishes a ConversionEvent on contract.ConversionSubject (the AB_EVENTS stream covers
// ab.events.>). It never blocks: a disconnected or closed publisher drops the event (counted like any drop).
func (p *Publisher) PublishConversion(ev *contract.ConversionEvent) bool {
	if p.closed.Load() || !p.nc.IsConnected() {
		return p.drop()
	}
	data, err := json.Marshal(ev)
	if err != nil {
		return p.drop()
	}
	if _, err := p.js.PublishAsync(contract.ConversionSubject, data); err != nil {
		return p.drop()
	}
	return true
}

func (p *Publisher) drop() bool {
	p.dropped.Add(1)
	if p.opt.OnDrop != nil {
		p.opt.OnDrop()
	}
	return false
}

// Dropped implements Sink.
func (p *Publisher) Dropped() uint64 { return p.dropped.Load() }

// Healthy implements Sink.
func (p *Publisher) Healthy() bool { return p.nc.IsConnected() }

// Conn exposes the NATS connection (tests/diagnostics).
func (p *Publisher) Conn() *nats.Conn { return p.nc }

func (p *Publisher) ensure(ctx context.Context) bool {
	if p.ensured {
		return true
	}
	if !p.nc.IsConnected() {
		return false
	}
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := EnsureStream(cctx, p.js, p.opt.MaxAge); err != nil {
		p.opt.Log.Warn("ensure events stream failed", "err", err.Error())
		return false
	}
	p.ensured = true
	return true
}

func (p *Publisher) run() {
	defer close(p.done)
	retry := time.NewTicker(time.Second)
	defer retry.Stop()
	batch := make([]*contract.DecisionEvent, 0, p.opt.BatchSize)
	for {
		select {
		case ev := <-p.queue:
			batch = append(batch[:0], ev)
			p.drain(&batch)
			p.send(batch)
		case <-p.stop:
			for {
				batch = batch[:0]
				p.drain(&batch)
				if len(batch) == 0 {
					return
				}
				p.send(batch)
			}
		case <-retry.C:
			p.ensure(context.Background())
		}
	}
}

// drain appends queued events to batch without blocking, up to BatchSize.
func (p *Publisher) drain(batch *[]*contract.DecisionEvent) {
	for len(*batch) < p.opt.BatchSize {
		select {
		case e := <-p.queue:
			*batch = append(*batch, e)
		default:
			return
		}
	}
}

// send hands a batch to JetStream. Events are dropped (and counted) while the
// transport is unavailable so that the queue cannot back up behind a dead server.
func (p *Publisher) send(batch []*contract.DecisionEvent) {
	ready := p.ensure(context.Background())
	for _, ev := range batch {
		if !ready {
			p.drop()
			continue
		}
		data, err := json.Marshal(ev)
		if err != nil {
			p.opt.Log.Error("marshal event failed", "err", err.Error())
			p.drop()
			continue
		}
		if tp := p.traceparent(ev); tp != "" {
			_, err = p.js.PublishMsgAsync(&nats.Msg{Subject: contract.DecisionSubject, Data: data, Header: nats.Header{"traceparent": []string{tp}}})
		} else {
			_, err = p.js.PublishAsync(contract.DecisionSubject, data)
		}
		if err != nil {
			if errors.Is(err, jetstream.ErrTooManyStalledMsgs) || errors.Is(err, nats.ErrConnectionClosed) {
				p.drop()
				continue
			}
			p.opt.Log.Warn("publish failed", "err", err.Error())
			p.drop()
		}
	}
}

func (p *Publisher) traceparent(ev *contract.DecisionEvent) string {
	if p.opt.Traceparent == nil {
		return ""
	}
	return p.opt.Traceparent(ev.RequestID)
}

// Close stops accepting events, flushes what is queued and closes NATS.
func (p *Publisher) Close(ctx context.Context) error {
	var err error
	p.once.Do(func() {
		p.closed.Store(true)
		close(p.stop)
		select {
		case <-p.done:
		case <-ctx.Done():
			err = ctx.Err()
		}
		select {
		case <-p.js.PublishAsyncComplete():
		case <-ctx.Done():
			if err == nil {
				err = ctx.Err()
			}
		}
		if ferr := p.nc.FlushWithContext(ctx); ferr != nil && err == nil && p.nc.IsConnected() {
			err = ferr
		}
		p.nc.Close()
	})
	return err
}

// Discard is a Sink that drops everything (used when NATS is disabled).
type Discard struct{ n atomic.Uint64 }

// Publish implements Sink.
func (d *Discard) Publish(*contract.DecisionEvent) bool { d.n.Add(1); return false }

// Healthy implements Sink.
func (d *Discard) Healthy() bool { return false }

// Dropped implements Sink.
func (d *Discard) Dropped() uint64 { return d.n.Load() }

// Close implements Sink.
func (d *Discard) Close(context.Context) error { return nil }
