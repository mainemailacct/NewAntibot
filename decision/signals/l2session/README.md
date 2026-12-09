# l2session (sensor phase, layer 2)

Reads `rc.Attrs`: `subres_js`, `cookie_persisted` (set by the edge, architecture 15.4). Silent when the attrs
are absent or when `sensor_status` is `nojs|error|invalid` (the L3 signal already explains it).

| Signal | Weight | Rule | FP reasoning |
|---|---|---|---|
| `l2.subres.script_missing` | 1.2 (conf 0.8) | `subres_js=missing` | Content blockers / cache edge cases; 0.96 pts. |
| `l2.cookie.not_persisted` | 1.0 (conf 0.7) | `cookie_persisted=0` | Safari ITP, strict cookie modes; 0.7 pts. Both together 1.66 < Challenge (2.8). |

Test: `go test -race -cover ./decision/signals/l2session`.
