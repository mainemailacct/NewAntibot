# l1tcp - L1 TCP/IP fingerprint signals

`l1tcp.New()` returns a `signal.Collector` (layer 1). It acts only when `rc.TCP != nil && rc.TCP.Trusted`.

| ID | Weight | Category | Fires when |
|---|---|---|---|
| `l1.tcp.os_mismatch` | 2.0 | unknown_bot | UA OS family (android/chromeos in linux; ios/macos in darwin) differs from the inferred stack family; confidence = 0.9 x guess confidence (guess must be >= 0.5). Linux UA + FreeBSD stack is not accused. |
| `l1.tcp.uncommon_stack` | 2.5 | automation_tool | scanner-like stack (zmap/masscan/nmap), tiny/zero window, no MSS, tiny MSS, MSS-only options, zero timestamp, reserved bits, non-zero option padding |
| `l1.tcp.tunnel_mss` | 0.8 | proxy | MSS in 1000..1359 (0.8 for >=1200, 0.9 below) |
| `l1.tcp.ttl_anomaly` | 0.6 | proxy | TTL 0, TTL not matching the stack's expected initial TTL, or > 40 hops |

### tunnel_mss never-fire list
MSS >= 1400 (Ethernet 1460/1440, **PPPoE 1452/1432**, 1448, 1420, 1412, 1410, 1400), 1360-1399
(very common mobile-carrier clamps 1360/1380/1390; also WireGuard's default MTU 1420 -> 1380, a
deliberate false negative), and carrier/consumer values 1336, 1340, 1344, 1348, 1350, 1356, 1358.

## Testing

    go test -race ./decision/signals/l1tcp/...
    go test -run '^$' -fuzz FuzzCollect -fuzztime 60s ./decision/signals/l1tcp/
