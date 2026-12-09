# testing/acme — Pebble end-to-end test for on-demand TLS

`./testing/acme/run.sh` runs `TestPebbleE2E` (`edge/internal/acme/pebble_e2e_test.go`) against
[Pebble](https://github.com/letsencrypt/pebble) — a test ACME CA, never a public one.

What it sets up (all removed on exit):

* Docker network `ab_t051_acme`
* `ab-t051-pebble` (`ghcr.io/letsencrypt/pebble`, validates HTTP-01 on 5002 and TLS-ALPN-01 on 5001) and
  `ab-t051-challtestsrv` (mock DNS, `ghcr.io/letsencrypt/pebble-challtestsrv`)
* `ab-t051-e2e`: a throw-away Alpine container running the cross-compiled Go test on that network, so the CA
  reaches the edge's challenge listeners without any host port or firewall change
* Redis: the shared dev Redis, **database 15 only** (`AB_ACME_PEBBLE_REDIS`, default
  `redis://host.docker.internal:6379/15`; the test refuses any other DB and flushes DB 15)

What the test proves:

1. Two edge instances (A on Pebble's validation ports, B on ephemeral ones) share one Redis DB.
2. An unverified domain is refused locally, gets the static certificate, no status record, and Pebble never
   sees the name.
3. A verified domain is issued once via edge B (challenge answered by edge A through shared storage); the leaf
   verifies against Pebble's root; `ab:acme:status:{host}` becomes `valid` with `notAfter`.
4. Edge A serves the same certificate (same serial) from Redis storage without issuing (`ab_acme_cache_hits_total`);
   stored private keys are not plaintext.
5. A domain whose challenge cannot validate (no DNS record) ends `failed` with `lastError`, falls back to the
   static certificate, and the next handshake is refused by the per-host backoff without contacting the CA.
6. Custom-domain HTTP requests redirect to HTTPS.

The script also counts Pebble's `Issued certificate` log lines (must be exactly 1) and fails if the unverified
host appears in Pebble's log. Run: `bash testing/acme/run.sh` (Docker Desktop, shared Redis up). First run pulls
the two Pebble images.
