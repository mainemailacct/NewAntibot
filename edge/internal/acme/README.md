# edge/internal/acme — on-demand TLS for custom domains (T-051, architecture 17.2)

CertMagic integration so the edge can obtain and renew certificates for **verified custom domains** on the
first TLS handshake. Off by default (`AB_ACME_ENABLED=0`); when off, the edge behaves exactly as before
(one static certificate).

| File | What |
|---|---|
| `manager.go` | `Manager`: `GetCertificate` (SNI selection), CertMagic `DecisionFunc`, rate limit, per-host backoff, HTTP-01 handler + HTTPS redirect, metrics hooks |
| `storage.go` | `RedisStorage`: CertMagic `Storage` + `Locker` + `LockLeaseRenewer` on Redis (`ab:acme:*`) |
| `crypt.go` | AES-256-GCM sealing of stored values (key rotation) |
| `status.go` | `ab:acme:status:{host}` records (`pending` / `valid` / `failed`) |

## Behaviour

* **Selection by SNI** (`Manager.GetCertificate`, the single function the TCP listener — and later the QUIC
  listener — use): the static `AB_EDGE_TLS_CERT/KEY` certificate for SNI-less clients, IP literals,
  `AB_DEFAULT_HOSTS` and any name the static certificate covers; CertMagic for everything else.
  TLS-ALPN-01 validation handshakes (`acme-tls/1`) always go to CertMagic.
* **Decision**: a host gets a certificate only if `ab:domain:{host}` exists with `verified=true`. IP literals,
  default hosts and static-certificate hosts are refused. A refused name is served the static certificate
  (browser name-mismatch error), and **the CA is never contacted**.
* **Rate limit** `AB_ACME_RATE_PER_MIN` (default 10, token bucket per edge process, renewals exempt) and
  **per-host exponential backoff** after a failed issuance (30 s doubling, max 1 h, in memory; reset on success).
* **Challenges**: TLS-ALPN-01 on the HTTPS listener, HTTP-01 on `AB_EDGE_HTTP_ADDR`
  (`/.well-known/acme-challenge/`; every other request for a custom domain gets a `308` to HTTPS, default hosts
  and IP hosts reach the app unchanged). Challenge data lives in shared storage, so any replica can answer a
  challenge started by another.
* **Storage** (shared by all replicas): hashes `ab:acme:data:{key}` (`v` sealed value, `m` modified, `s` size);
  locks `ab:acme:lock:{name}` with `SET NX PX 30s`, renewed every 10 s while held, released by owner token
  (Lua compare-and-delete); a crashed holder's lock expires. Key names are readable (needed for `List`);
  **values are AES-256-GCM encrypted** with `AB_ACME_STORAGE_KEY`, the key name is bound as additional data.
* **Status**: `ab:acme:status:{host}` = `{"state","notAfter","lastError","updatedAt"}` written on every state
  change; the API returns it as `tls` on `GET /v1/domains` (and the verify response).
* **Metrics**: `ab_acme_certs_total{result=obtained|renewed|failed|refused|rate_limited}`,
  `ab_acme_cache_hits_total` (handshake served from the in-memory cache or Redis storage without issuing).

## Key rotation

`AB_ACME_STORAGE_KEY` is a comma separated list of 32-byte keys (64 hex chars or base64). The **first** key
encrypts, **all** keys decrypt. To rotate: prepend a new key (`openssl rand -hex 32`), deploy, keep the old key
until every stored value was rewritten (certificates are rewritten on renewal; or delete `ab:acme:data:*` and let
certificates be re-issued), then drop the old key. Losing all keys only costs re-issuance.

## Tests

* `go test -race ./edge/internal/acme` — unit tests with miniredis: storage conformance (store/load/delete/list/
  stat), encryption at rest and rotation, lock contention across two "edges", lease renewal/expiry, decision
  rules, backoff, rate limit, status records, SNI selection, HTTP handler.
* `testing/acme/run.sh` — the Pebble end-to-end test (`TestPebbleE2E`, gated by `AB_ACME_PEBBLE=1`), see
  `testing/acme/README.md`.
