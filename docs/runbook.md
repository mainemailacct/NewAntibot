# Production runbook

For operators running ANTIBOT in production (Kubernetes with the Helm chart `infra/helm/antibot`, or compose-based hosts). The developer workflow is in `docs/runbook-dev.md`. Contracts: `docs/architecture.md` (section 17.7). Companion documents: `docs/security/checklist.md` (findings and hardening requirements), `docs/privacy/*`.

Conventions: `<ns>` is the Kubernetes namespace, `<rel>` the Helm release, `edge`/`api`/`ingest`/`dashboard` the workloads. Commands are examples; adapt names to your environment. Never paste real secrets into tickets or chat; use your secret store.

## 1. System map and data flow

```
visitor -> edge (443/tcp, 443/udp HTTP/3, 80/tcp ACME) -> destination
              |  reads link config, whitelists, flags, pool state    (Redis)
              |  publishes decision/conversion/login events          (NATS JetStream AB_EVENTS)
              v
           ingest -> ClickHouse (decision_events + rollups, conversions, login_risk_events)
           api    -> Postgres (accounts, links, audit)  -> publishes config to Redis (ab:link:*, ab:config:events)
           dashboard -> api
```
Failure behaviour you should know: the edge keeps serving when NATS is down (events buffer in memory, then are dropped and counted in `ab_events_dropped_total`), when ClickHouse is down (events wait in NATS), when Postgres or the API is down (links already published to Redis keep working; no changes possible). When Redis is down the edge degrades (collectors that need Redis are skipped, link cache serves what it has) and `/readyz` returns 503 for Redis. Protection degrades before availability by design.

Ports: edge 443/tcp, 443/udp, 80/tcp public; edge metrics 9100, API 4000, dashboard 3000, NATS 4222/8222, Redis 6379, ClickHouse 8123/9000, Postgres 5432 private only.

## 2. Pre-production hardening (do this once; failures here are findings F-1, F-5, F-7, F-8)

1. Set `AB_ENV=prod`. The edge then ignores all `AB_DEV_*` switches; the API and ingest refuse to start while `AB_SESSION_SECRET`, `AB_TOKEN_KEY`, `AB_IP_HASH_KEY` or `AB_CLICKHOUSE_PASSWORD` still have the published dev defaults. Also set `AB_AUTH_STUB=0`.
2. Generate all keys with `openssl rand -base64 48` (at least 32 bytes of entropy each) and store them in the secret store (`existingSecret` for the chart). Set `AB_FP_HASH_KEY` explicitly: if it is unset the edge derives it from `AB_TOKEN_KEY` and a token-key rotation would reset every device hash.
3. Data plane: Redis with ACL user + password and TLS; NATS with user/password (or nkeys) and TLS; ClickHouse and Postgres with strong, unique passwords and TLS where the network is not isolated; no public ports for any of them (NetworkPolicy: only edge, api, ingest, dashboard may connect). The dev compose files do not do this.
4. TLS: the edge terminates TLS (TLS 1.2+). Put API and dashboard behind a TLS terminator that adds `Strict-Transport-Security`. Until the dashboard sets its own headers (finding F-7), add `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin` and `frame-ancestors 'none'` at the proxy.
5. `AB_TRUSTED_PROXIES`: list only the CIDRs of your load balancer/CDN. A wrong value lets visitors spoof their address via `X-Forwarded-For`. With a cloud load balancer in front of the edge, keep `externalTrafficPolicy: Local` (or PROXY protocol) so client addresses survive.
6. Build with Go 1.26.11 or newer (finding F-1); rebuild images from `golang:1.26-alpine` after the patch release and redeploy.
7. Pin images by digest in your release (finding F-10); run containers read-only with `cap_drop: ALL` and `no-new-privileges` (chart `securityContext`).
8. Back up before the first upgrade (section 7) and test a restore.

## 3. Deploy

### 3.1 First install
1. Provision Postgres, Redis, NATS (JetStream on), ClickHouse (or enable `dev.enabled=true` for a single-replica kind test only).
2. Create the secret (keys from section 2) and DNS for your short-link domain(s) pointing to the edge Service (TCP 443, UDP 443, TCP 80).
3. `helm upgrade --install <rel> infra/helm/antibot -n <ns> --create-namespace -f values-prod.yaml`. The pre-install Job applies the Postgres migrations and the ClickHouse DDL.
4. Verify: `kubectl -n <ns> rollout status deploy/<rel>-edge deploy/<rel>-api`; `curl -fsS https://<host>/healthz`; `curl -fsS https://<host>/readyz` shows `{"redis":true,"nats":true}`; log in to the dashboard, create a link, open it, see the decision in the live feed.
5. Create the first organisation owner (register) and enable TOTP; then set `AB_PLATFORM_ADMIN_EMAILS` for platform admins and restart the API.

### 3.2 Upgrade
1. Read the release notes and `docs/architecture.md` for contract changes (events, Redis keys, env).
2. Back up (section 7).
3. `helm upgrade` runs the migration Job first. The edge, API and ingest are rolling, so old and new versions overlap: migrations are additive (new columns, tables and idempotent views), so the previous version keeps working while the new one rolls out.
4. Watch (section 9) for five minutes: error rate, decision latency p99, `ab_events_dropped_total`, ingest lag.

### 3.3 Rollback
- Application images: `helm rollback <rel> <revision> -n <ns>`. Safe because migrations are additive; the previous version ignores new columns and tables.
- A bad configuration (`AB_*` change): revert the values and `helm upgrade`.
- A bad ML model: in the dashboard (or `POST /v1/models/<previous>/activate`) activate the previous version; the edge reloads within a minute; the model file hash is checked on load. Use `mode` shadow to observe before activating again.
- Never roll back by restoring a database backup unless data corruption is proven; you would lose events and config written since.

### 3.4 Milestone 5 switches
- `AB_ESCALATE_INTERACTIVE` (default `1`; Helm `config.escalateInteractive`): `0` turns off the interactive step after a solved proof of work for visitors with automation evidence. See the deployment guide for what the step uses.
- `AB_QUIC_CAPTURE` (default `1`; Helm `config.quicCapture`): `0` serves HTTP/3 without the QUIC Initial capture and silences the `l1.quic.*` signals. Use it for throughput measurements only.
- `AB_EDGE_HSTS` (Helm `config.edgeHsts`): set it only for hosts served over real TLS. A browser that has seen the header refuses plain HTTP for that host until `max-age` expires, so test with a short `max-age` first.

## 4. Migrations

| Store | Mechanism | Notes |
|---|---|---|
| Postgres | Drizzle migrations: `api migrate` (the chart's pre-upgrade Job) | Additive. Run once from one runner (the chart's Job); do not run two in parallel. |
| ClickHouse | `runMigrations` (API/ingest start, the one-shot step in the Job): idempotent statements `migrations/*.sql` (including `006` decision-log projection), then the lock-guarded rollup3 backfill, then the projection materialisation | Rollup backfill needs ingest paused (`scale ingest=0`) the first time (005-style); the chart does this. |
| Redis | No migrations; `api resync` republishes link and domain config | Use after a Redis flush: `kubectl -n <ns> exec deploy/<rel>-api -- docker-entrypoint.sh resync` |

Migration 006 (T-055): the projection `p_log` on `decision_events` is added by `ALTER TABLE ... ADD PROJECTION IF NOT EXISTS`. New parts have it at once; existing parts are rewritten by a background mutation (`ALTER TABLE ... MATERIALIZE PROJECTION p_log`) that `runMigrations` starts only while some active part lacks the projection. Expect extra disk (the projection holds a second copy of the rows ordered by `(org_id, ts, event_id)`) and extra I/O while it runs: about 1 minute per million rows on a small node. Watch with `SELECT * FROM system.mutations WHERE NOT is_done`. Queries work throughout; they get fast as parts finish. ClickHouse refuses lightweight `DELETE` on a table with projections, so the erasure endpoint deletes decision events with `ALTER TABLE ... DELETE` (a synchronous mutation that rewrites the affected parts and their projection); expect erasure to take seconds, not milliseconds, on large tables. To skip the projection, drop it (`ALTER TABLE <db>.decision_events DROP PROJECTION p_log`); the decision log then falls back to the slow path.

Failure handling: a migration Job that fails leaves the old version running. Fix the cause and re-run the Job; every statement is idempotent. If a runner crashed while holding the rollup lock, the lock table `<db>._migration_lock_rollup3` is taken over after 30 minutes, or drop it by hand when you know no runner is active.

## 5. Key rotation and secrets inventory

| Secret | Used for | Where | Rotation effect |
|---|---|---|---|
| `AB_TOKEN_KEY` | Signs sensor/PoW/challenge tickets, clearance and device cookies, click ids, honeypot tokens, decoy references; derives the sensor payload key | edge, api (click id verification) | Without a dual-key window every outstanding token fails and every device id is re-minted. **Dual-key window supported** (below). |
| `AB_FP_HASH_KEY` | Device-hash HMAC | edge | Resets all device hashes: device history, many-IP and honeypot device state start empty; no user-visible effect. No window needed. |
| `AB_IP_HASH_KEY` | ipHash HMAC | edge, api, ingest | Unlinks all earlier ipHashes: flags, rate state and history restart; erasure by IP for old events needs the old key. No window; keep the old key in the vault for the retention period if you must serve erasure requests for old data. |
| `AB_SESSION_SECRET` | Signs dashboard session cookies; HKDF base for the AES keys of TOTP secrets and alert-channel secrets, recovery-code HMAC, login-risk HMACs | api | All users are signed out; **TOTP secrets and alert channel secrets become undecryptable** (no dual-key support: finding F-3, risk accepted). See below. |
| `AB_POOL_KEY` | Pool id and org-tag HMAC (M4) | edge | Pool state restarts (7 d TTL); `l8.pool.flagged` is quiet for up to 7 days. All edges must share the same value at the same time. |
| `AB_ACME_STORAGE_KEY` | Encrypts ACME account and certificate keys in Redis (M4) | edge | Stored keys cannot be read after a change: delete `ab:acme:*` (except status keys) and let the edge re-issue (mind the CA rate limits). Check the T-051 notes for dual-key support at integration. |
| `AB_CAPTCHA_KEY` | Encrypts organisation CAPTCHA provider secrets (M5) | api, edge | Stored provider secrets cannot be decrypted with a new key: those organisations behave as having no provider until the secret is entered again. See 5.4. |
| Database, NATS, ClickHouse, Redis passwords | Service access | all | Rotate in the store, update the secret, roll the workloads. |
| API keys (`ab_...`) | Customer automation | api | Revoke and create new in the dashboard; keys act with their creator's role. |

### 5.1 `AB_TOKEN_KEY` with a dual-key window (supported)
Variable `AB_TOKEN_KEY_PREV` holds the previous key. While it is set, the edge **verifies** tickets, cookies, click ids, honeypot and decoy references signed with either key and **signs** only with `AB_TOKEN_KEY`; the API verifies click ids with either key (conversion postbacks). Procedure:
1. Generate the new key. Make sure `AB_FP_HASH_KEY` is set explicitly (section 2.2).
2. Set `AB_TOKEN_KEY_PREV=<current key>` and `AB_TOKEN_KEY=<new key>` on the **edge and the API** in the same rollout. Roll the edge first (the pods are interchangeable because both keys verify), then the API.
3. Keep the window open at least 7 days (click ids and conversion postbacks) and ideally up to 1 year (device cookies; after that they are simply re-minted, which only resets device history).
4. Remove `AB_TOKEN_KEY_PREV` and roll again. Tokens signed with the old key are then refused (verified by `TestTokenKeyRotationWindow`).
5. Emergency (key compromise): rotate without a window (set only the new key). Visitors get new cookies and tickets; outstanding conversions with old click ids fail with `unknown_click_id` for the postbacks in flight.
Rotate on a schedule (at least yearly) and on any suspicion.

### 5.2 `AB_SESSION_SECRET` (disruptive)
1. Warn users: everyone must log in again, re-enrol TOTP, and re-enter webhook secrets of alert channels.
2. In Postgres, before the rollout: `UPDATE users SET totp_secret_enc = NULL, totp_enabled_at = NULL, totp_last_step = NULL;`, `DELETE FROM totp_recovery_codes;` and `UPDATE alert_channels SET secret_enc = NULL, enabled = false;` (the old ciphertexts cannot be decrypted with the new key; otherwise TOTP logins fail and webhook deliveries error after the rotation). Users re-enrol TOTP; admins re-enter channel secrets and re-enable the channels.
3. Change the secret and roll the API; flush the sessions (`SCAN ab:sess:*` then `DEL`) to end old sessions.
Because of this cost, rotate `AB_SESSION_SECRET` only on suspicion of compromise or at a planned maintenance window. A dual-key implementation is a tracked follow-up.

### 5.3 Other keys
`AB_IP_HASH_KEY` and `AB_FP_HASH_KEY`: set the new value on all consumers at once (edge, api, ingest), roll, done. `AB_POOL_KEY`: update on every edge and roll. `AB_ACME_STORAGE_KEY`: see table. After every rotation record the date in your change log.

### 5.4 `AB_CAPTCHA_KEY` (organisation CAPTCHA secrets)
The API encrypts an organisation's CAPTCHA provider secret with a key derived from `AB_CAPTCHA_KEY` when the secret is saved. It does not decrypt it again: the startup resync republishes the stored ciphertext unchanged, and the API keeps showing `secretSet: true`. The edge decrypts the secret with its own key when it reads the organisation setting (cached for 15 seconds). If the two keys differ, decryption fails and the edge treats that organisation as provider `none`. Captcha challenges then fall back to proof of work (counted by `ab_captcha_fallback_total{reason="no_provider"}`), and the interactive step uses the built-in puzzle. No alert covers this yet, and there is no dual-key window for this key.

To change the key:
1. Set the new value, at least 32 characters, on the API and the edge in the same rollout (Helm: `secrets.captchaKey` or the `existingSecret`; Compose: `.env`). Roll both.
2. For each organisation with a provider, open Organisation settings, keep or select the provider, enter the site key and **enter the secret again**. The dashboard accepts an empty secret field when the provider is unchanged, and then keeps the old ciphertext, which the edge cannot read.
3. Check that `ab_captcha_fallback_total{reason="no_provider"}` stops growing and that `ab_captcha_verify_total{provider,result}` counts the provider's results again.

## 6. Incident response

**Roles:** incident lead, communicator, operator on call. Severity: S1 (redirects down or wrong destination, data exposure), S2 (protection degraded, analytics delayed), S3 (single customer).

### 6.1 First 15 minutes
1. Confirm and classify. Check `/readyz`, the edge dashboard in Grafana, and `kubectl get pods`.
2. Preserve evidence: copy the relevant logs (`kubectl logs --since=2h`), note times and versions; do not restart before copying if the issue is a crash.
3. Contain (below), then fix, then communicate and write the post-incident review within 5 days.

### 6.2 Playbooks
- **Redirects return 404/5xx for everyone.** Check edge pods and Redis (`/readyz`). If Redis was flushed, run `api resync`. If a deploy just happened, roll back (3.3). The edge serves cached links for the cache TTL while Redis is down.
- **Legitimate visitors are being challenged or blocked (false-positive wave).** Check the last deploy, model activation and threshold changes. Fastest relief: set the affected org or link to a more permissive mode (`protection.mode`), add affected CIDRs to the org whitelist (effective within 10 s), or activate the previous model. Compare the human challenge pass rate before and after. Capture example request ids from the decision log for the post-incident review.
- **Bot flood / DoS on the edge.** Scale the edge (section 8); tarpit and challenge absorb bot traffic; tighten the link mode to `strict`; add network-level limits at the load balancer or CDN. The edge drops events (not requests) under overload: check `ab_events_dropped_total`.
- **Suspected key compromise.** Treat as S1. Rotate the affected key with the emergency path (section 5), rotate dependent credentials, review the audit log (`GET /v1/audit-log`) and `apikey.use` entries, revoke API keys, force logout (flush sessions). For `AB_IP_HASH_KEY` or `AB_POOL_KEY`: rotate and note the privacy impact for the breach assessment.
- **Customer account takeover.** Revoke their sessions and API keys, reset TOTP in Postgres, inspect `login_risk_events` and the audit log, notify the customer.
- **Data exposure or breach.** Decide within 72 hours whether the regulator and affected controllers must be notified (GDPR Art. 33/34). Stored visitor data is pseudonymous (hashes, no raw IPs); staff data in Postgres includes emails and Argon2id hashes. Document scope using ClickHouse retention windows (90 days of events).
- **Malicious or abusive link (phishing report).** Use the abuse report workflow (`/v1/admin/abuse/reports`): the platform admin can disable the link (`disabled_abuse`); the edge serves the neutral page within seconds of the config event.
- **Ingest lag / DLQ growth.** See 9 (alerts). Scale `ingest`, inspect DLQ headers (`x-ab-dlq-reason`), fix the producer, replay valid messages with `nats` CLI.
- **CAPTCHA provider errors (M5).** A timeout, network failure or provider 5xx gives `captcha_status = error`: the visitor is allowed through (fail-open) and no signal is added. Watch `ab_captcha_verify_total{provider,result="error"}`; there is no alert for it yet. A provider outage therefore lets bots through the CAPTCHA step as well, so consider switching the affected links to the built-in challenges (challenge type change in the link form) until the provider recovers. Check the provider's status page and the secret (a wrong secret also shows as errors, see 5.4).
- **ClickHouse down.** Events accumulate in JetStream (retention per stream config); recover the node, ingest catches up. Analytics endpoints return 5xx meanwhile; the edge is unaffected.

### 6.3 After the incident
Review timeline and root cause, add a test or alert, update this runbook and the findings table in `docs/security/checklist.md`.

## 7. Backup and restore

| Store | What | How | Frequency | Restore test |
|---|---|---|---|---|
| Postgres | All account and link data | `pg_dump -Fc` or managed snapshots with PITR | Daily full + WAL/PITR | Quarterly restore into a scratch database; run `api resync` after restoring |
| ClickHouse | `decision_events`, `conversions`, `login_risk_events`, labels (rollups can be rebuilt) | Native `BACKUP DATABASE <db> TO ...` or volume snapshots; also keep the NATS stream retention long enough to replay | Daily | Restore into a scratch database; check `count()`; recreate rollups by running the migrations (the lock-guarded backfill rebuilds rollup3 from raw events) |
| Redis | Mostly derived (link cache, flags, sessions); `ab:acme:*` (certificates) and `ab:pool:*` matter | RDB/AOF snapshot of the ACME keys; everything else can be rebuilt by `api resync` | Daily snapshot | Restore, then `api resync` |
| NATS JetStream | In-flight events | Stream replication (R3) and file storage on durable volumes; no separate backup needed if ClickHouse is healthy | n/a | Verify stream state after a node loss |
| Secrets | Keys listed in section 5 | Secret store with versioned backup; store the previous keys until their windows end | On change | Verify access during the restore test |
| Model files | `AB_MODEL_DIR` + registry | Included in image or volume snapshot | On change | Check SHA-256 matches the registry |

Encrypt backups at rest and restrict access: they contain pseudonymous personal data and, for Postgres, hashed credentials. Apply the retention in `docs/privacy/dpia-notes.md` to backups too (a deleted data subject may remain in backups until they expire; document that in your notice).

Restore order after a full loss: secrets, Postgres, Redis (or empty), `api resync`, ClickHouse, NATS, then edge/api/ingest/dashboard; verify with the first-install checks.

## 8. Scaling

- **Edge:** stateless; scale on CPU through the HPA. Load figures and per-core capacity come from `testing/load` (see the M4 load report for numbers on your hardware class); size so that p99 decision latency stays under the budget at 80 % CPU. Keep at least 2 replicas and a PodDisruptionBudget. Redis connections: set `AB_REDIS_POOL_SIZE` per edge pod to the number of cores times 4 as a start, and use `AB_REDIS_READ_URL` for a read replica when Redis reads dominate.
- **Redis:** one primary with replicas for the read path is enough for a single region; the hot keys are listed in architecture section 9. Redis Cluster is possible: multi-key operations use hash tags and no cross-slot transactions on the request path (see architecture section 17.6). Watch memory (`ab:px:*`, `ab:pool:*` grow with distinct visitors) and eviction policy `noeviction` for the config keys; set `maxmemory` with headroom of 30 %.
- **NATS:** 3 nodes with R3 streams for production; consumer lag is the signal to scale ingest.
- **Ingest:** scale replicas up to the number of stream consumers you configured; batch size `AB_INGEST_BATCH_SIZE`, flush `AB_INGEST_FLUSH_MS`.
- **ClickHouse:** vertical first; the decision-log projection roughly doubles the disk for `decision_events`; keep TTLs (90 d) and monitor `system.parts`. Merge pressure shows as many small parts: raise the ingest batch size before adding nodes.
- **API/dashboard:** stateless; 2 replicas each; sessions live in Redis.
- **Capacity quick check:** a click is one event of about 1 KB in NATS and about 0.3 KB per row compressed in ClickHouse (measured 10 M rows: 800 MB for the base table); with a projection about 1.6 GB per 10 M rows.

## 9. Alert handling

Metrics: edge `ab_edge_requests_total`, `ab_edge_decision_seconds`, `ab_edge_collector_errors_total`, `ab_events_dropped_total`, `ab_sensor_collect_total`, `ab_pow_result_total`, `ab_key_status_total`, `ab_model_load_errors_total`; API/ingest `/metrics` (request duration, NATS consumer lag, ClickHouse insert latency, DLQ count). Example rules live in `infra/prometheus/rules.yml` (T-053).

| Alert (symptom) | First checks | Actions |
|---|---|---|
| Edge 5xx or readiness failing | `kubectl describe pod`, Redis `/readyz`, last deploy | Restart unhealthy pods, roll back, fix Redis |
| Decision p99 above budget | `ab_edge_collector_seconds` by collector, Redis latency, CPU | Scale edge, find the slow collector (the engine degrades it after its timeout), check Redis |
| `ab_events_dropped_total` rising | NATS reachable? Publisher buffer full? | Restore NATS; scale edge/NATS; events are lost only while dropping |
| Ingest consumer lag growing | ClickHouse insert latency, ingest pods | Scale ingest, check ClickHouse disk/merges, raise batch size |
| DLQ count rising | DLQ headers for the reason | Fix producer/schema mismatch; replay |
| Sensor collection rate drops | Sensor bundle loaded (`ab_sensor_variants_loaded`), browser release | Redeploy the bundle; check CSP changes at the proxy |
| Challenge pass rate drops | Recent PoW difficulty or model change | Lower difficulty (`AB_POW_*`), roll back the model |
| Model load errors | `ab_model_load_errors_total`, registry hash | Restore the file from the image, fix the registry entry |
| ACME certificate expiry < 14 days or issuance failures | `ab:acme:status:{host}`, port 80 reachability, CA rate limits | Fix HTTP-01 reachability or DNS; re-trigger issuance from the dashboard |
| Disk > 80 % (ClickHouse, Redis AOF, NATS) | Which table/stream | Extend volume, shorten TTL, purge old partitions |
| Login risk spikes | `GET /v1/analytics/login-risk` | Credential stuffing: the engine already challenges/blocks; consider the operator's allow-list |

## 10. Routine operations
- Weekly: check the audit log for unexpected changes, review abuse reports, confirm backups completed.
- Monthly: apply base-image and dependency updates (Dependabot PRs), run `govulncheck ./...` and `npm audit --omit=dev`, review the model shadow metrics, test a restore.
- Quarterly: rotate `AB_TOKEN_KEY` (dual window), review the admin list and API keys, review this runbook.
- Yearly: full restore exercise, penetration test, review the threat model and the privacy notice.
