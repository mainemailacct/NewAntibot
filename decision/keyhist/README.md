# keyhist

Device-key history (architecture 16.3), same shape as `devhist` but keyed by the pseudonymous key id (`kid`).

| Redis key | Type | TTL | Content |
|---|---|---|---|
| `ab:kh:{kid}` | HASH | 90 d | `first, last, n, days, human, bot` (`days` = distinct UTC days with an observation) |
| `ab:kh:dh:{kid}` | HyperLogLog | 24 h | device hashes seen with this kid |
| `ab:kh:ua:{kid}` | HyperLogLog | 24 h | UA families seen with this kid |

API: `New(rdb, Config{Now})`, `Lookup(ctx, kid) (History, error)`, `Observe(ctx, kid, deviceHash, uaFamily string, verdict Verdict) error`,
and `Adapter` (string verdicts for the edge). Lookup counts do not include the request being decided; the edge calls
`Observe` after every sensor/challenge-phase decision. Empty kid is a no-op; Redis errors are returned.
Test: `go test ./decision/keyhist` (miniredis).
