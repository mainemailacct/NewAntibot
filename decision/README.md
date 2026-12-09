# decision

In-process decision engine and signal collectors (architecture sections 5-7, 15). M2 packages:
`engine` (two-phase: request/sensor, see its README), `devhist` (device history), `signals/l2session`,
`signals/l3browser`, `signals/l4history` (sensor phase). Each has its own README with signals, weights and tests.
Regenerate the catalogue after changing any Def: `go run ./decision/cmd/catalog > contracts/signal-catalog.json`.

M3 additions (T-034): `signals/l6behavior` (behaviour), `signals/l7challenge` (PoW, puzzle, device key, PAT attrs),
`keyhist` + `signals/l7keyhist`, `botauth` + `signals/l7botauth` (Web Bot Auth), `pat` (Privacy Pass token type 2),
`signals/l8nav` (navigation), `signals/l8trap` (honeypot, decoy, canary). See each README.

## Cross-site pool (T-052, architecture 17.3)

`decision/pool` holds the pure pool logic: keyed ids (`PoolID`, `OrgTag`, HMAC-SHA256 under `AB_POOL_KEY`), the `Report` wire format, `Build` (reporting exclusions: no `ip` for mobile/CGNAT/private, nothing for verified agents or whitelisted visitors, only BLOCK/DECEIVE verdicts), `Apply` (idempotent per (pool id, org tag) ZSET write with a per-org rate limit and a 256-member bound) and `Count`. `signals/l8pool` emits `l8.pool.flagged` (weight 1.5, never a veto): distinct other-org tags over the request's ip/device/kid pool keys, n >= `AB_POOL_MIN_ORGS`, score `min(1,(n-2)/3)`, confidence 0.6 (ip) / 0.8 (device, kid), evidence `pool_orgs`. Orgs with `pooling=off` never read. Test: `go test ./decision/pool ./decision/signals/l8pool`.
