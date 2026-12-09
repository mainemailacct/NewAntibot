package server

import (
	"context"
	"log/slog"
	"time"

	"github.com/redis/go-redis/v9"

	"antibot/decision/signals/l8pool"
	"antibot/edge/internal/config"
	"antibot/edge/internal/events"
	"antibot/edge/internal/pool"
)

// poolRuntime is everything run.go needs from the cross-site pool (17.3).
type poolRuntime struct {
	Collector l8pool.Config // for wire.Deps.Pool (empty Key = pooling disabled)
	Observer  PoolObserver  // nil when disabled
	closers   []func()
}

// Close stops the reporter and the consumer.
func (p *poolRuntime) Close() {
	for i := len(p.closers) - 1; i >= 0; i-- {
		p.closers[i]()
	}
}

// startPool starts the pool reporter and the queue-group aggregator on the events
// publisher's NATS connection. Without AB_POOL_KEY pooling is off and nothing starts.
func startPool(ctx context.Context, cfg *config.Config, rdb redis.UniversalClient, pub *events.Publisher, log *slog.Logger) *poolRuntime {
	p := &poolRuntime{}
	if len(cfg.Pool.Key) == 0 {
		return p
	}
	modes := pool.NewModes(rdb, 0)
	p.Collector = l8pool.Config{Key: cfg.Pool.Key, MinOrgs: cfg.Pool.MinOrgs, Mode: modes.Mode}
	rep, err := pool.NewReporter(pool.ReporterOptions{Conn: pub.Conn(), Key: cfg.Pool.Key, Modes: modes, MaxPerOrgMin: cfg.Pool.MaxPerOrgMin, Log: log})
	if err != nil {
		log.Warn("pool reporter disabled", "err", err.Error())
	} else {
		p.Observer = rep
		p.closers = append(p.closers, func() {
			c, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			rep.Close(c)
		})
	}
	// The consumer retries in the background: NATS may not be reachable yet.
	cctx, cancel := context.WithCancel(ctx)
	p.closers = append(p.closers, cancel)
	go func() {
		for {
			cons, err := pool.StartConsumer(cctx, pub.Conn(), rdb, cfg.Pool.MaxPerOrgMin, log)
			if err == nil {
				<-cctx.Done()
				cons.Close()
				return
			}
			select {
			case <-cctx.Done():
				return
			case <-time.After(5 * time.Second):
			}
		}
	}()
	return p
}
