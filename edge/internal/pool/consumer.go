package pool

import (
	"context"
	"encoding/json"
	"log/slog"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/redis/go-redis/v9"

	dpool "antibot/decision/pool"
)

// ConsumerName is the durable consumer and queue group shared by all edges.
const ConsumerName = "pool-agg"

// Consumer aggregates PoolReports from AB_POOL into Redis. All edges share one
// durable queue group, so each report is applied by exactly one edge.
type Consumer struct {
	sub *nats.Subscription
}

// StartConsumer subscribes and applies reports until Close. maxPerOrgMin is
// AB_POOL_MAX_PER_ORG_MIN, enforced here (not only at the publisher) so a
// misbehaving edge cannot flood the pool.
func StartConsumer(ctx context.Context, nc *nats.Conn, rdb redis.UniversalClient, maxPerOrgMin int, log *slog.Logger) (*Consumer, error) {
	if log == nil {
		log = slog.Default()
	}
	js, err := nc.JetStream()
	if err != nil {
		return nil, err
	}
	cfg := &nats.StreamConfig{Name: dpool.Stream, Subjects: []string{dpool.Subject}, MaxAge: dpool.TTL, Storage: nats.FileStorage}
	if _, err := js.AddStream(cfg); err != nil {
		if _, uerr := js.UpdateStream(cfg); uerr != nil {
			return nil, uerr
		}
	}
	sub, err := js.QueueSubscribe(dpool.Subject, ConsumerName, func(m *nats.Msg) {
		var rep dpool.Report
		if err := json.Unmarshal(m.Data, &rep); err != nil || !rep.Valid() {
			_ = m.Term()
			return
		}
		cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		_, aerr := dpool.Apply(cctx, rdb, rep, time.Now(), maxPerOrgMin)
		cancel()
		if aerr != nil {
			log.Warn("pool aggregate failed", "err", aerr.Error())
			_ = m.NakWithDelay(time.Second)
			return
		}
		_ = m.Ack()
	}, nats.Durable(ConsumerName), nats.ManualAck(), nats.AckWait(10*time.Second), nats.DeliverAll())
	if err != nil {
		return nil, err
	}
	return &Consumer{sub: sub}, nil
}

// Close stops the subscription (the durable consumer survives).
func (c *Consumer) Close() {
	if c != nil && c.sub != nil {
		_ = c.sub.Drain()
	}
}
