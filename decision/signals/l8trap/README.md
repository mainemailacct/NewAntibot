# signals/l8trap

Deception collector (architecture 16.4). All phases, I/O. All three signals are VetoBot (weight 4.0, `automation_tool`).

| Signal | Source |
|---|---|
| `l8.honeypot.hit` | `EXISTS` of `ab:hp:d:{device_id}`, `ab:hp:k:{kid}` (only when `key_status` is not `invalid`) or `ab:hp:i:{ipHash}` |
| `l8.decoy.followed` | `EXISTS ab:decoy:d:{device_id}` |
| `l8.canary.hit` | attr `canary = 1` (request phase only; no Redis needed) |

One pipelined round trip. The IP flag is ignored for mobile and private/CGNAT addresses, matching the writer's rule.
Whitelisted and verified agents are handled by the engine (VetoAllow wins) before collectors and are never flagged by the
edge, so this package has no allow-list. A Redis error is a collector error unless a canary already decided the request.
Test: `go test ./decision/signals/l8trap`.
