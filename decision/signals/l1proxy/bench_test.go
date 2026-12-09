package l1proxy

import (
	"context"
	"fmt"
	"os"
	"sort"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"antibot/decision/signal"
)

// TestLatencyShared measures collector latency against the shared Redis
// (DB 4 only). Opt-in: ANTIBOT_REDIS_BENCH=1 [ANTIBOT_REDIS_ADDR=localhost:6379].
func TestLatencyShared(t *testing.T) {
	if os.Getenv("ANTIBOT_REDIS_BENCH") != "1" {
		t.Skip("set ANTIBOT_REDIS_BENCH=1 to run")
	}
	addr := os.Getenv("ANTIBOT_REDIS_ADDR")
	if addr == "" {
		addr = "localhost:6379"
	}
	rdb := redis.NewClient(&redis.Options{Addr: addr, DB: 4})
	defer rdb.Close()
	ctx := context.Background()
	if err := rdb.FlushDB(ctx).Err(); err != nil {
		t.Skip(err)
	}
	defer rdb.FlushDB(ctx)
	// Baseline: bare PING round trip on this host (Docker Desktop loopback is slow).
	base := make([]time.Duration, 0, 2000)
	for i := 0; i < 2000; i++ {
		st := time.Now()
		if err := rdb.Ping(ctx).Err(); err != nil {
			t.Fatal(err)
		}
		base = append(base, time.Since(st))
	}
	sort.Slice(base, func(i, j int) bool { return base[i] < base[j] })
	bp99 := base[int(float64(len(base)-1)*.99)]
	t.Logf("baseline PING p50=%v p99=%v", base[len(base)/2], bp99)
	c := New(rdb, Config{})
	const n = 5000
	lat := make([]time.Duration, 0, n)
	for i := 0; i < n; i++ {
		rc := &signal.RequestContext{
			IPHash: fmt.Sprintf("ip%d", i%500), UserAgent: "UA", LinkID: "l",
			Enrich: signal.Enrichment{ASN: uint32(i % 7), ASNClass: "residential", Country: "CH"},
			Attrs:  map[string]string{"device_id": fmt.Sprint("d", i%300)},
		}
		st := time.Now()
		if _, err := c.Collect(ctx, rc); err != nil {
			t.Fatal(err)
		}
		lat = append(lat, time.Since(st))
	}
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	p := func(q float64) time.Duration { return lat[int(float64(n-1)*q)] }
	t.Logf("n=%d p50=%v p95=%v p99=%v max=%v", n, p(.5), p(.95), p(.99), lat[n-1])
	// One round trip means collector p99 should be ~ the PING p99 plus a small overhead.
	if over := p(.99) - bp99; over > 30*time.Millisecond {
		t.Errorf("collector p99 %v exceeds baseline PING p99 %v by %v (>30ms)", p(.99), bp99, over)
	}
}
