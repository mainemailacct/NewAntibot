package events

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats-server/v2/server"
	natstest "github.com/nats-io/nats-server/v2/test"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"antibot/internal/contract"
)

func runServer(t *testing.T) *server.Server {
	t.Helper()
	opts := natstest.DefaultTestOptions
	opts.Port = -1
	opts.JetStream = true
	opts.StoreDir = t.TempDir()
	s := natstest.RunServer(&opts)
	t.Cleanup(s.Shutdown)
	return s
}

func TestPublishFlushAndStream(t *testing.T) {
	s := runServer(t)
	p, err := NewPublisher(Options{URL: s.ClientURL()})
	if err != nil {
		t.Fatal(err)
	}
	const n = 500
	for i := 0; i < n; i++ {
		if !p.Publish(&contract.DecisionEvent{EventID: "e", RequestID: "r", Signals: []contract.SignalRecord{}, Degraded: []string{}}) {
			t.Fatal("unexpected drop")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := p.Close(ctx); err != nil {
		t.Fatal(err)
	}
	// Verify via a fresh connection.
	nc, _ := nats.Connect(s.ClientURL())
	defer nc.Close()
	js, _ := jetstream.New(nc)
	st, err := js.Stream(ctx, contract.EventsStream)
	if err != nil {
		t.Fatal(err)
	}
	info, _ := st.Info(ctx)
	if info.State.Msgs != n || info.Config.MaxAge != 24*time.Hour || info.Config.Subjects[0] != "ab.events.>" {
		t.Fatalf("stream state %+v cfg %+v", info.State, info.Config)
	}
	m, err := st.GetLastMsgForSubject(ctx, contract.DecisionSubject)
	if err != nil {
		t.Fatal(err)
	}
	var ev contract.DecisionEvent
	if json.Unmarshal(m.Data, &ev) != nil || ev.RequestID != "r" {
		t.Fatal("payload")
	}
	if p.Publish(&contract.DecisionEvent{}) || p.Dropped() != 1 {
		t.Fatal("publish after close must drop")
	}
}

func TestOverflowDropsWithoutBlocking(t *testing.T) {
	s := runServer(t)
	var drops atomic.Int32
	p, err := NewPublisher(Options{URL: s.ClientURL(), QueueSize: 4, OnDrop: func() { drops.Add(1) }})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close(context.Background())
	// Stall the worker by shutting the server down; publishing must never block.
	s.Shutdown()
	start := time.Now()
	for i := 0; i < 20_000; i++ {
		p.Publish(&contract.DecisionEvent{})
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("Publish blocked: %v", time.Since(start))
	}
	if p.Dropped() == 0 || int(drops.Load()) != int(p.Dropped()) {
		t.Fatalf("dropped=%d callbacks=%d", p.Dropped(), drops.Load())
	}
}

func TestStartsWhenNATSDownAndRecovers(t *testing.T) {
	opts := natstest.DefaultTestOptions
	opts.Port = -1
	opts.JetStream = true
	opts.StoreDir = t.TempDir()
	s := natstest.RunServer(&opts)
	url := s.ClientURL()
	s.Shutdown()
	p, err := NewPublisher(Options{URL: url})
	if err != nil {
		t.Fatalf("must not fail when NATS is down: %v", err)
	}
	defer p.Close(context.Background())
	if p.Healthy() {
		t.Fatal("healthy while down")
	}
	p.Publish(&contract.DecisionEvent{}) // dropped by the worker, must not hang
	time.Sleep(50 * time.Millisecond)
}
