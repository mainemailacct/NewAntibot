# l4history (sensor phase, layer 4)

`New(lookuper, Config{})` where lookuper is a `*devhist.Store`. Needs `rc.Attrs["device_hash"]`
(empty -> no signals) and `rc.IPHash`. A Redis error is returned (engine marks `l4history` degraded).
Counts exclude the request being decided (the edge calls `Observe` afterwards).

| Signal | Weight | Rule (defaults) |
|---|---|---|
| `l4.device.many_ips` | 2.0 (conf 0.8) | `IPs24h > 5`; score 0.5 + 0.1 per extra IP. Limit x2 for mobile ASNs (Wi-Fi/cellular roaming), x4 more for iOS/Safari |
| `l4.device.ip_crowded` | 1.5 (conf 0.7) | `Devices1h > 8` from the client IP; x4 for mobile ASNs (CGNAT), x4 more iOS/Safari; skipped for private IPs |
| `l4.device.bad_history` | 2.5 (conf 0.9) | flagged (score 1) or `bot >= 3 && bot > 2*human` (0.8) |
| `l4.device.good_history` | -1.5 (conf 0.9) | `human >= 3`, no bot verdicts, observed on >= 2 UTC days (first/last differ by day) |

iPhones and Macs produce near-identical hashes across users, hence the low-entropy relaxation.

Test: `go test -race -cover ./decision/signals/l4history`.
