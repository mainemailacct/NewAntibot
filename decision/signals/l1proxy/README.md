# l1proxy — residential-proxy, click-farm and velocity heuristics

`New(rdb redis.UniversalClient, cfg Config) signal.Collector` keeps short-window
statistics per ipHash and per device in Redis and emits four signals.
Each `Collect` is **one pipelined Redis round trip** (reads and writes together);
private IPs write and emit nothing; a Redis error is returned (engine marks degraded).

Keys are `ab:px:<kind>:<id>:<bucket>`; `<id>` is an ipHash or a truncated SHA-256 of the
device ID / link ID (never raw IPs or cookies). Every key has TTL = 2 windows (max 50 min).
HyperLogLog counters (`PFADD`/`PFCOUNT`) read the current and previous bucket, so the
effective window is between 1x and 2x the configured one.

| Signal | Weight | Default thresholds (Config) | False-positive rationale |
|---|---|---|---|
| `l1.proxy.ip_churn` | 2.2 | one device ID: >=6 IPs (full 12), >=3 ASNs (full 5), >=2 countries (full 3) in 10 min | Wi-Fi<->cellular is 2 ASNs, same country: silent. IP-count alone is lower confidence (0.8; 0.5 on mobile ASNs, which rotate addresses). 2 countries (VPN toggle) is capped at score 0.7. |
| `l1.proxy.fp_diversity` | 1.2 | >=8 distinct UA/Accept-Language/sec-ch-ua/JA4 profiles per IP in 10 min (full 40) | Confidence x0.1 mobile (CGNAT), x0.4 business, x0.3 education/government. A 4-device household never reaches 8. |
| `l1.proxy.velocity` | 2.5 | per IP+link >=30 req/min (full 120); per IP globally >=60 (full 300); sliding (current + weighted previous minute) | Same ASN-class dampening of confidence. |
| `l1.proxy.session_burst` | 1.5 | >=15 freshly minted device IDs from one IP in 5 min (full 60) | Same dampening; only counts when `device_id_new=="1"`. |

Score ramps from 0.5 at the start threshold to 1.0 at the "full" threshold. All values
are overridable via `Config`; `Config.Now` injects the clock for tests.

## Testing
```
go test -race ./decision/signals/l1proxy/...
# opt-in latency measurement against the shared Redis (DB 4 only, flushed):
ANTIBOT_REDIS_BENCH=1 go test -run TestLatencyShared -v ./decision/signals/l1proxy/
```
Unit tests use miniredis with a controllable clock and a go-redis hook that asserts
exactly one pipeline and zero single commands per request.
