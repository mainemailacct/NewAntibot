# @antibot/api

Fastify 5 (TypeScript, ESM) control-plane API + ingest worker (T-010, T-011). Contract: `contracts/openapi.yaml`.

## Run

```
npm run dev -w @antibot/api      # tsx watch, port 4000 (AB_API_PORT)
npm test -w @antibot/api         # vitest, uses app.inject with mocked deps
npm run build -w @antibot/api    # tsc -> dist/
```

Config is read from `AB_*` env vars and validated with zod in `src/config.ts`. The dev auth stub is enabled only with `AB_ENV=dev AB_AUTH_STUB=1`
(headers `X-AB-Dev-User`, `X-AB-Dev-Org`, optional `X-AB-Dev-Role`).

## Layout

- `src/app.ts` - `buildApp(opts)` factory (helmet, sensible, standard error format, autoload of modules under `/v1`). Pass `probes` to avoid real connections in tests.
- `src/config.ts` - zod-validated environment.
- `src/clients/` - factories: postgres (`postgres` + `drizzle-orm`), redis (`ioredis`), clickhouse (`@clickhouse/client`), nats.
- `src/plugins/` - cross-cutting plugins registered in `buildApp` (not prefixed): `auth-stub.ts` provides `app.authenticate`.
- `src/types/fastify.d.ts` - `request.auth`, `app.authenticate`, `app.config`, `app.probes`.
- `src/modules/*` - feature modules.

## Module convention

Each module is a folder `src/modules/<name>/` whose `index.ts` default-exports a Fastify plugin (`FastifyPluginAsync`).
`@fastify/autoload` registers every module with prefix `/v1` (the folder name is NOT added to the prefix, so declare full
paths such as `/links` inside the module). Protect routes with `{ preHandler: app.authenticate }`. Errors: throw
`app.httpErrors.*` or ZodError; the global handler renders `{"error":{"code","message","details"}}`.
Helpers/schemas inside a module go in sibling files that are not named `index.*` (autoload only loads `index`).

Error bodies, pagination (`?limit=&cursor=` -> `{items,nextCursor}`) and entity shapes follow `contracts/openapi.yaml`;
types are available from `@antibot/contracts`.

## Health

`GET /v1/healthz` -> `200 {"status":"ok"|"degraded","deps":{"postgres","redis","clickhouse","nats"}}` (each `"ok"|"down"`).

## Analytics pipeline (T-011)

Edge decision events (`ab.events.decision.v1`) -> **ingest worker** -> ClickHouse -> analytics / SSE / export / privacy endpoints.

### Ingest worker

`npm run ingest -w api` (entry `src/workers/ingest.ts`, logic `src/workers/ingest-core.ts`). Creates/updates the `AB_EVENTS` stream and the durable
pull consumer `ab-ingest`, validates each message (zod mirror of `contracts/schemas/decision-event.schema.json`), batch-inserts (1000 rows or 1 s)
and acks only after the insert succeeded. Invalid messages are published to `ab.events.dlq` (headers `x-ab-dlq-reason`, `x-ab-dlq-subject`) and
`term`ed. ClickHouse errors are retried with exponential backoff (messages stay un-acked; at-least-once delivery, so a crash between insert and
ack can duplicate rows). SIGTERM/SIGINT drains the in-flight batch. Prometheus metrics on `AB_INGEST_METRICS_ADDR` (default `:9464`, `/metrics`):
`ab_ingest_ingested_total`, `ab_ingest_invalid_total`, `ab_ingest_insert_errors_total`, `ab_ingest_batch_seconds`, `ab_ingest_lag`.

Config (all optional): `AB_EVENTS_STREAM`, `AB_EVENTS_SUBJECTS`, `AB_EVENTS_DECISION_SUBJECT`, `AB_EVENTS_DLQ_SUBJECT`, `AB_EVENTS_CONSUMER`,
`AB_INGEST_BATCH_SIZE`, `AB_INGEST_FLUSH_MS`, `AB_SSE_HEARTBEAT_MS`, `AB_SSE_BUFFER`, `AB_EXPORT_MAX_ROWS` (default 100000).

### ClickHouse

`src/clickhouse/migrations/*.sql` use a `{{db}}` placeholder and are applied idempotently (`CREATE ... IF NOT EXISTS`) by the ingest worker at start
and lazily by the API on first analytics/privacy request. `001` = base `decision_events` (identical to `contracts/clickhouse/001_decision_events.sql`,
checked by a test), `002` = `decision_hourly` (SummingMergeTree, 400 d TTL) + materialized view (decision events only). Ranges > 48 h are served from the
rollup for the hour-aligned middle and from raw rows for the partial edge hours, so numbers are exact. The rollup holds no `ip_hash`, so privacy
deletion removes raw rows only; aggregated counts remain (anonymous).

### Metric definitions

`clicks` = `decision` events (one per visit); `challenge_pass` events add to `human` and `challengedPassed` (a challenged visitor who passed is 1 click, human, and stays in `challenged`) but never to `clicks`; `human` = `is_human` decisions + passes; `bots` = action `BLOCK`/`DECEIVE` and not verified agent;
`challenged` = action `CHALLENGE`; `whitelisted`, `verifiedAgents` from their flags. `botsByCategory` sums to `bots` (empty category -> `unknown`).
`humanRate = human / clicks`. Defaults: `to` = now, `from` = `to - 24 h`; max range 400 days; timeseries max 5000 buckets.

### Endpoints (all under `/v1`, org-scoped via `request.auth.orgId`, parameterized SQL only)

- `GET /analytics/overview|timeseries|breakdown|decisions|export` - see `contracts/openapi.yaml`. Decision cursor = base64url(`ts|event_id`), order `(ts, event_id)` desc.
- `GET /analytics/export?format=csv|json` streams at most `AB_EXPORT_MAX_ROWS` rows, `Content-Disposition: attachment`. CSV header (RFC 4180, CRLF):
  `ts,event_id,event_type,request_id,link_id,slug,action,outcome,dest_host,risk,log_odds,mode,category,is_human,verified_agent,whitelisted,country,asn,asn_class,device_type,os,browser,ip_hash,ja4,degraded,signals`
  (`degraded` joined by `|`, `signals` as a JSON string; text cells starting with `= + - @` are prefixed with `'`).
- `GET /stream/decisions` SSE (`event: decision`, trimmed payload without fingerprints/features, `: hb` every 15 s, per-client buffer `AB_SSE_BUFFER` drop-oldest, one shared NATS subscription that exists only while clients are connected).
- `POST /privacy/delete` `{ip}|{ipHash}` (owner/admin) -> `202 {ipHash,status,deletedEvents,flaggedKeysDeleted}`; deletes the caller org's rows for that hash (lightweight `DELETE`): decision events of every phase (incl. beacon and honeypot events), `conversions` and `decision_labels` of those requests, `login_risk_events`; `DEL ab:ip:flagged:{ipHash} ab:ip:flagcand:{ipHash}`; logs `privacy.delete` with the hash only (T-055).

### Seeding and tests

`npm run seed:events -w api -- --org <org> --links l1,l2 [--days 30] [--per-day 10000] [--seed 1] [--db name] [--live --rate 20]`.
`npm test -w api`: unit tests are pure; `test/pipeline.test.ts` is an integration test (self-skips when ClickHouse/NATS are down) that uses a per-run ClickHouse db / NATS stream (`ab_t024b_<id>`, `t024b_<id>_AB_EVENTS`; concurrent runs cannot collide), Redis DB 7, and cleans up after itself.
## Control plane (T-010)

Modules: `auth`, `links`, `domains`, `whitelist`, `abuse`, `audit` (+ `plugins/openapi-docs.ts`). Postgres (Drizzle) is the source of
truth; every change is published to Redis for the edge (`src/lib/publish`, architecture section 9).

### Database
- Schema: `src/db/schema.ts`; migrations: `drizzle/` (generate with `npm run db:generate -w @antibot/api`).
- `npm run db:migrate -w @antibot/api` applies them; the server also applies them at startup when `AB_ENV=dev`.
- Ids are UUIDv7 (time-ordered), so list endpoints paginate on `id` with an opaque cursor.

### Auth and guards
- Register creates user + org + `owner` membership. Sessions live in Redis `ab:sess:{id}` (7 d, sliding) behind the signed
  `ab_session` cookie (HttpOnly, SameSite=Lax, Secure in prod). Passwords: argon2id. Login and register: 10/min per ipHash.
- Roles: `viewer` < `member` < `admin` < `owner`. Links: mutate = member+. Domains, whitelist, audit log, abuse admin = admin+.
  Roles are re-read from Postgres on every request.
- Mutations need `application/json` and an allowed `Origin` (`AB_ALLOWED_ORIGINS`, `AB_API_URL`, `AB_PUBLIC_BASE_URL`); a request
  that carries the session cookie but no Origin is refused. `POST /v1/abuse/reports` is public and exempt from the Origin check.
- Dev stub (`AB_ENV=dev AB_AUTH_STUB=1`): `X-AB-Dev-User` / `X-AB-Dev-Org` / optional `X-AB-Dev-Role`; use UUIDs so user/org rows are created on demand (needed for Postgres-backed routes).

### Links, screening, abuse
- Destinations (and fallback / decoy / targeting URLs) must be http(s), without credentials, and (outside dev) not
  localhost / private IP / `.local` / `.internal` -> `422 destination_rejected`. Then `src/lib/screening` runs providers:
  `api/data/blocklist-domains.txt` (comment-able; subdomains match), URLhaus hostfile `AB_DATA_DIR/feeds/urlhaus-hosts.txt`
  (downloaded daily when `AB_URLHAUS_FEED=1`), Google Safe Browsing when `AB_GSB_API_KEY` is set (fails open) -> `422 destination_blocked`.
- Reserved slugs: `__ab healthz readyz robots.txt favicon.ico api`. Interactive challenge on a permissive link -> `422 invalid_protection`.
- QR: `GET /v1/links/{id}/qr?format=png|svg&size=64..2048` (ECC M, encodes `shortUrl`).
- Abuse: public report -> matched to a link by (host, slug); admin `PATCH status=actioned` sets the link to `disabled_abuse`
  (owners cannot re-enable it).

### Redis publishing
`publishLink` / `unpublishLink` / `publishDomain` / `unpublishDomain` / `publishWhitelist` write exactly the keys, version
counters and `ab:config:events` messages of architecture section 9. `resyncAll` (startup, `npm run resync -w @antibot/api`) rewrites
everything from Postgres, deletes stale keys (click counters are kept) and bumps the versions once.

### Scripts
- `npm run seed -w @antibot/api` - demo org/user (`demo@antibot.local`, password `AB_SEED_PASSWORD`), 4 links, one whitelist entry; idempotent.
- `npm run resync -w @antibot/api`.
- `/v1/openapi.yaml` serves `contracts/openapi.yaml`; `/docs` renders it with Redoc.

### Tests
`npm test -w @antibot/api` needs the shared dev stack: it creates and drops a per-run Postgres database `ab_t024b_<id>` and uses Redis DB 7 (ClickHouse tests use per-run databases `ab_t024b_*`).
`test/contract.test.ts` checks every operation of the tags it owns is routed; `checkResponse()` in `test/openapi.ts` validates
responses against the OpenAPI schemas.

### Docker
`docker build -f api/Dockerfile -t antibot-api .` (context = repo root). Entrypoint: `server` (default), `ingest`
(runs `dist/ingest.js`, provided by T-011), `migrate`.

## Detection API (T-024b, architecture 15.7-15.11)

### Two-phase events and ClickHouse migrations
`004_m2_sensor.sql` (mirrors `contracts/clickhouse/002_m2_sensor.sql`): adds `phase`, `device_hash`, `sensor_ms`, `sensor_build` to `decision_events`
(M1 rows read as `phase = 'request'`), creates `decision_labels`, replaces the M1 rollup views by `decision_rollup` + `decision_rollup_mv` (SummingMergeTree of
per-event counters, 400 d TTL) and backfills it once from the raw events (only while the rollup is empty). `decision_hourly` is kept but no longer written
(`002`/`003` no longer create views). Ingest accepts the new fields; events without them default to `phase = request`.
Races: when the API and the ingest worker run the very first migration concurrently on a non-empty M1 database the backfill could run twice; start one of them first.

### Metric definitions (normative: architecture 15.8; M1 data without sensor events keeps its M1 meaning)
Per event (the same predicates drive the raw path and the rollup view):
- `clicks` = request-phase `decision` events (`phase = request`). `sensorChecked` = clicks with `outcome = sensor`.
- **Final verdict** of a request = its sensor-phase event, else its request-phase event. `finals` = request-phase decisions with `outcome != sensor` plus every sensor-phase event.
- `human` = final-verdict events with `is_human` (or `event_type = challenge_pass`), plus M1 `challenge_pass` events (phase request); `challengedPassed` counts only those M1 passes.
- `bots` = final-verdict events with action `BLOCK`/`DECEIVE` (or sensor-phase `challenge_fail`) that are neither human nor `verified_agent`. `botsByCategory` = `bots` by the **final** category.
- `challenged` = request-phase `action = CHALLENGE` (the ambiguous band). Routine sensor checks of low-risk visitors are not challenged.
- `unresolved` = request-phase `outcome = sensor`, older than 60 s, with no sensor-phase event of the same `request_id` (any time later); counted neither human nor bot, and not attributed to a category/action.
  Raw path: exact anti-join. Rollup window: `sum(sensor_checked) - sum(sensor_resolved)`, which can differ by a request whose sensor event falls into a different hour than its request at the window boundary. The rollup window always ends >= 60 s before now.
- `whitelisted`, `verifiedAgents` = request-phase events with the flag. `humanRate = human / clicks`.
- Timeseries/overview buckets use each event's own timestamp (a sensor-phase verdict lands in the bucket of the sensor event).
- Breakdown: `human`/`bot` from the final verdict; `total` = clicks for country/device_type/os/browser/asn_class and = final verdicts for `category`/`action` (so those rows sum to clicks minus unresolved/pending; a pass belongs to the `CHALLENGE` row as in M1).
- Overview `totals` always include `unresolved` and `sensorChecked` (integers).

### Endpoints added
- `GET /v1/signals` - `contracts/signal-catalog.json` (loaded once at startup from `AB_SIGNAL_CATALOG_PATH` or found by walking up), sorted by ID, `ETag` + `304`.
- `GET /v1/analytics/signals?from&to&linkId` - per signal over final-verdict events (request phase without sensor page + sensor phase, which already lists prior + new signals):
  `hits` = events containing the signal, `hitRate = hits / final-verdict events in scope`, `avgPoints` = mean `points`, `byAction` (action of the final event), `byPhase` (`request`/`sensor`, extra field).
  Reads only `signals.id/.layer/.points` sub-columns + `phase/action` of the time range; see `scripts/perf-analytics.ts` for timings.
- `GET /v1/analytics/decisions` - one entry per request-phase event with its sensor-phase event merged: verdict fields (`action`, `outcome`, `risk`, `category`, `is_human`, `signals`, `phase`, ...) are the final ones;
  extra fields `request_action`, `request_risk`, `request_signals` (phase 1) and `sensor_signals` (signals first seen in the sensor phase), `sensor_event_id`, `device_hash`, `sensor_ms`, `sensor_build`.
  `action`/`category` filters match the final verdict. New optional `from`/`to`; without `from` the lookback is 30 days (bounds the join).
- `GET /v1/analytics/export` - one row per event (both phases); CSV/JSON gain `phase`, `device_hash`, `sensor_ms`, `sensor_build`.
- `GET /v1/stream/decisions` - events carry `phase`, `device_hash`, `sensor_ms`, `sensor_build`; a sensor-phase event has the same `request_id` as its request-phase event, clients replace that row.
- `POST /v1/analytics/labels {requestId, label: human|bot, note?}` (member+) -> `decision_labels` (`source: manual`), audit `label.create`. The request must exist in the caller's org (`404` otherwise, so other orgs' IDs are indistinguishable from unknown ones).
  Dev-only ground truth: body `source: "harness"` is accepted only when `AB_ENV=dev` **and** the caller authenticated with an API key carrying the scope `labels:harness` (`403 harness_disabled` / `harness_scope_required` otherwise; the scope is read from `request.auth.scopes`, provided by the API-key authenticator).

### Links
`protection.sensor` (`auto|always|adaptive|off`, default `auto`) and `protection.overrides` (`weights` in [-5, 5], `disabled`; each list <= 50 entries; IDs validated against the catalogue, `422 unknown_signal`) are accepted on create/update, returned, audited and published in the `LinkConfig`.
On update, omitted `sensor`/`overrides` keep their value; `overrides: {}` clears. `challengeType: none` forces the sensor off at the edge (the stored value is published unchanged).
## Platform features (T-024a)

Modules: `apikeys`, `totp`, `org` (members + invites), `admin`; shared code in `src/lib/{api-keys,totp,crypto,login,platform}.ts`.
Migration `drizzle/0001_t024a_platform_auth.sql` (new tables `api_keys`, `org_invites`, `totp_recovery_codes`; new `users` columns
`platform_role`, `totp_secret_enc`, `totp_enabled_at`, `totp_last_step`; additive, applied on M1 databases without data loss - see `test/migration.test.ts`).

### API keys
Format `ab_<8-char prefix>_<32-char secret>` (alphanumeric, CSPRNG), returned once by `POST /v1/api-keys`; stored as SHA-256 hex (`key_hash`) with the
prefix as lookup column (unique). Verification: lookup by prefix, constant-time compare of the SHA-256 (a dummy hash is compared for unknown prefixes),
then not revoked / not expired / creator still a member. Used as `Authorization: Bearer <key>`; the key acts in its org with the **creator's current role**
(demotion or removal applies at once; removing a member also revokes their keys). Per-key rate limit `AB_API_KEY_RATE_LIMIT` (default 600/min, Redis fixed
window, 429 + `Retry-After`). `lastUsedAt` and an `apikey.use` audit entry are refreshed at most once a minute per key; create/revoke are audit-logged.
A request carrying `Authorization: Bearer` is never rescued by a cookie. Key management itself is session-only and admin+.

Scope <-> route map (default deny, `requiredScope()` in `src/lib/api-keys.ts`; matched on the Fastify route pattern):

| Scope | Routes |
| --- | --- |
| `links:read` | `GET /v1/links`, `/v1/links/:id`, `/v1/links/:id/qr` (any GET under `/v1/links`) |
| `links:write` | `POST/PATCH/PUT/DELETE` under `/v1/links` |
| `analytics:read` | `GET /v1/analytics/*`, `GET /v1/stream/*`, `GET /v1/signals` |
| `whitelist:write` | every method under `/v1/whitelist` (also lists) |
| (none: session only) | `/v1/auth/*`, `/v1/org/*`, `/v1/api-keys*`, `/v1/admin/*`, `/v1/domains*`, `/v1/audit-log`, `/v1/privacy/*`, `/v1/abuse/reports` (admin side), analytics writes (labels) |

Wrong scope -> `403 insufficient_scope`; session-only route -> `403 api_key_not_allowed`; bad/unknown/revoked/expired key -> generic `401`.
New routes under the prefixes above automatically fall under the matching scope; add a branch there for any new top-level prefix.

### TOTP 2FA
RFC 6238 (SHA-1, 6 digits, 30 s, +-1 step). `POST /auth/totp/setup` stores a fresh secret **encrypted** (AES-256-GCM, key = HKDF-SHA256 of
`AB_SESSION_SECRET` with purpose `totp-secret-v1`, stored as `v1.<iv>.<tag>.<ct>`); 2FA is off until `/auth/totp/enable` verifies a code and returns 10
recovery codes (`xxxx-xxxx-xxxx-xxxx`, 80 bits, stored as HMAC-SHA256 keyed by a derived key; case/dash-insensitive; single use). Rotating
`AB_SESSION_SECRET` makes stored TOTP secrets and recovery hashes unreadable (users must re-enrol; session cookies are invalidated too) - rotate with a
maintenance step that disables 2FA or re-encrypts using the `v1` prefix as the key version.
Replay: the accepted time step is stored (`totp_last_step`, atomic conditional UPDATE); a code whose step is not greater is refused. Login: password step
returns `{totpRequired, loginTicket}` (random 256-bit, Redis `ab:login-ticket:{sha256}`, 5 min, single use, no cookie); `POST /auth/login/totp`
completes with `code` or `recoveryCode`. Brute force: per-IP route limit (10/min) plus per-user lockout - 5 failed second-factor attempts (any of
login/enable/disable) lock the user for 15 min (`429 totp_locked`, even for a correct code). `disable` accepts `code` or `recoveryCode` and wipes secret +
recovery codes. All steps are audit-logged; secrets never appear in audit/logs.

### Members and invites
Invite = pending `users` row (`password_hash='!'`, cannot log in) + `org_invites` row (SHA-256 of the 256-bit token, 72 h, single use claimed by an atomic
UPDATE). `POST /org/members` returns `inviteUrl` (`<first AB_ALLOWED_ORIGINS>/accept-invite?token=...`) once; no e-mail is sent. Re-inviting a pending
e-mail replaces the token. E-mails that already have an account are refused (`409 already_registered`; invites are for new accounts, so a token can never
change an existing password). Accept: unknown 404, used 409, expired 403, else sets password/name, creates the membership, starts a session (returns `Me`).

RBAC matrix (roles re-read from Postgres each request; API keys never reach these routes):

| Action | owner | admin | member | viewer |
| --- | --- | --- | --- | --- |
| list members, list/create/revoke API keys | yes | yes | no | no |
| invite / change to role `owner` or `admin` | yes | no | no | no |
| invite / change to `member` or `viewer` | yes | yes | no | no |
| change role / remove a user currently `owner` or `admin` | yes | no | no | no |
| change role / remove a user currently `member` or `viewer` | yes | yes | no | no |
| remove yourself (leave) | yes* | yes | yes | yes |
| `/admin/*` (platform admin only) | no | no | no | no |

\* not if you are the last owner (`409 last_owner`, enforced under row locks on the org's owner memberships).
Other routes keep the M1 matrix (links mutate = member+, domains/whitelist/audit/org abuse = admin+).

### Platform admin
`users.platform_role = 'admin'`, granted (grant-only) to the e-mails in `AB_PLATFORM_ADMIN_EMAILS` at server start and in the seed; the seed also creates
`admin@antibot.local` (own org "Platform", password = seed password) as platform admin. `/auth/me` returns `platformRole`. `GET /admin/abuse/reports`
(filters `status`, `host`) and `PATCH /admin/abuse/reports/:id` work across orgs; `actioned` sets the reported link to `disabled_abuse` and republishes
(`link.upsert`) via the shared takedown service. The role is re-read from Postgres per request and grants nothing else.

### Tests
`test/{apikeys,totp,members,admin,migration}.test.ts`. Isolation env vars (defaults unchanged): `AB_TEST_DB` (database name), `AB_TEST_REDIS_URL`.

## Milestone 3 API (T-037, architecture 16.5, 16.6, 16.8)

### ClickHouse migration `005_m3.sql`
Migrations 001-004 are immutable (databases that ran them never re-run them), so everything M3 is in `005` and is idempotent (`ADD COLUMN IF NOT EXISTS`, `CREATE ... IF NOT EXISTS`, guarded backfills):
- The first statements mirror `contracts/clickhouse/003_m3.sql` one for one (a test compares them and runs the contract file against a real ClickHouse): `decision_events` gains `kid`, `model_log_odds`, `model_version`, `model_applied`, `pow_ms`, `variant` (old rows read `''/0/''/0/0/-1`); tables `conversions` (ReplacingMergeTree, key `(org_id, request_id, conversion_id)`, newest `ts` wins) and `login_risk_events`.
- The M2 rollup (`decision_rollup`, its view, `decision_signal_rollup`) cannot change shape, so the M3 semantics live in **new** `decision_rollup3` / `decision_signal_rollup3` (+ views `decision_rollup3_mv`, `decision_signal_rollup3_mv`). The M2 tables and views are untouched (still written, no longer read by the API; drop them once nothing reads them). Their numbers are identical to the M2 ones for M1/M2 data: `test/migration-005.test.ts` seeds M1 + M2 events, runs the frozen M2 queries (`test/fixtures/m2/queries.m2.ts`) before and the M3 queries after 005 on both read paths and asserts equality.
- **Backfill is exactly-once and lock-guarded** (`ensureRollupViews` in `src/clickhouse/migrate.ts`, SQL in `migrations/guarded/005_rollup3_views.sql`, not part of the plain statement loader): every runner (API, ingest, the one-shot step) first checks whether both views exist. Otherwise it tries `CREATE TABLE <db>._migration_lock_rollup3` **without** `IF NOT EXISTS`; only the runner whose CREATE succeeds truncates the rollup3 tables (clears a crashed attempt's partial rows), backfills from the raw events and creates the views, then drops the lock. The others poll until both views exist (`waitMs`, default 15 min, then an error that names the table to drop). A lock older than `staleMs` (default 30 min, `metadata_modification_time`) belongs to a crashed holder and is renamed away and retaken. Remaining caveat: events inserted into `decision_events` between the backfill and the view creation are not in the rollup, so the first run must happen while nothing inserts.
- **Upgrade order**: `scripts/bootstrap.sh` (step 2c, `scripts/lib/ch-migrate-step.sh`) on an existing stack runs `docker compose stop ingest` (a durable JetStream consumer: nothing is lost), builds the api image, then one-shot `docker compose run --rm --no-deps api ch-migrate` (`src/clickhouse/migrate-cli.ts`), and only then `docker compose up -d` restarts everything; the runtime runners find the views and skip the backfill. A fresh install needs nothing (empty database). The step is never fatal: if it cannot run, API/ingest migrate at start under the same lock. A downgraded (M2) API/ingest against a migrated database keeps working (it uses the M2 tables only).

### Metric definitions (M3; supersedes the M2 text above where they differ - M1/M2 data keeps its numbers)
Per event: `clicks` = request-phase `decision`. A **page-serving event** (`outcome` sensor | pow | puzzle) is never a final verdict. **Final verdict** of a request = its latest phase event by phase order challenge > sensor > request that does not serve a page; `behavior` (phase beacon) and `honeypot` events never change it. `finals`, `human`, `bots` use the final-verdict events (`challenge_pass` = human, `challenge_fail` in sensor/challenge phase = bot, request-phase BLOCK/DECEIVE = bot, verified agents neither).
- `unresolved` = a request in the window whose latest event served a page and that has no final verdict: sensor page without sensor-phase event after 60 s, PoW/puzzle page (`outcome` pow|puzzle, any phase) without a later challenge-phase event after 120 s. Raw path: exact grouping by `request_id`; rollup path: `sum(clicks) - sum(finals)` (the rollup window ends >= 120 s before now).
- New `totals`: `challengeServed` (requests that were served the PoW page: request/sensor-phase `outcome = pow`), `challengePassed` (challenge-phase `challenge_pass`), `challengePassRate = challengePassed / challengeServed` (0 without pages; abandoned pages count against it), `honeypotHits` (events `event_type = honeypot`), `canaryHits` (request-phase events with the signal `l8.canary.hit`), `clickQuality` = `null` without beacons, else `{beacons, mean, p50, p90, buckets: [{from, to, count}] (20-point buckets)}` over the `risk` (behaviour score) of beacon events whose request has a **human** final verdict. `clickQuality` always reads raw rows (beacons are sparse and opt-in).
- `GET /analytics/signals`: over final-verdict events of the request, sensor and challenge phases plus beacon behaviour events; `byPhase` has `request|sensor|challenge|beacon`; the layers 6-8 appear like any other.
- `GET /analytics/decisions`: one entry per request-phase event; all later events of the request are merged: the verdict fields (`action`, `outcome`, `risk`, `category`, `is_human`, `signals`, `phase`, `kid`, `model_log_odds`, `model_version`, `model_applied`, `pow_ms`, `variant`) are the final ones, `request_action/_risk/_signals`, `sensor_signals`, `challenge_signals`, `sensor_event_id`, `challenge_event_id`, `phases` (every event of the request: request/sensor/challenge/beacon/honeypot), `beacon` (`{risk, signals}` or null), `honeypot_hits`. `action`/`category` filters match the final verdict.
- `GET /analytics/export` (CSV/JSON): one row per event, new columns `kid, model_log_odds, model_version, model_applied, pow_ms, variant`. `GET /stream/decisions` forwards every event (all phases) with the same new fields; clients update the row of the `request_id`.

### Conversions
- `POST /v1/conversions {clickId, value?, currency?, conversionId?, ts?}` (session member+ or API key scope `conversions:write`): `clickId` is verified with `AB_TOKEN_KEY` (`src/lib/cid.ts`, checked against `contracts/test-vectors/tokens.json`) and must resolve to `ab:cid:{rid}` of the caller's org; forged, malformed, expired, unknown or foreign ids all answer `422 unknown_click_id`. Publishes a `ConversionEvent` (source `postback`) with JetStream on `AB_EVENTS_CONVERSION_SUBJECT` (`503` when NATS/the stream is unavailable); `202 {requestId, conversionId}`; `conversionId` defaults to the request id. Idempotent: a marker `ab:conv:seen:{org}:{rid}:{conversionId}` (30 d) skips republishing, and the table dedupes on its key (queries group by the key, newest `ts` wins).
- `GET /v1/analytics/conversions?from&to&linkId` (`analytics:read`; default lookback 30 days): conversions of the clicks that fall in the window (conversions up to 8 days after the window are matched), by final verdict: `totals {clicks, conversions, value, botConversions}`, `byVerdict` for `human|bot|unresolved` (`clicks`, `conversions`, `conversionRate` = converting requests / clicks, `value`; verified agents and still-pending requests are only in `totals.clicks`), plus `byLink` and `botConversionList` (latest 100 bot conversions: `requestId, linkId, conversionId, value, currency, ts, source`).
- Ingest (`src/workers/ingest-core.ts`) pulls three durable consumers (`<AB_EVENTS_CONSUMER>`, `-conversion`, `-login`): decision events, `ab.events.conversion.v1` -> `conversions`, `ab.events.login.v1` -> `login_risk_events` (T-038 produces those); invalid messages go to the DLQ as before. New event fields default as in `003_m3.sql`; `variant` null/absent -> -1.

### Models API (platform admin, session only)
`AB_MODEL_DIR` (default `./ml/models`) holds `<version>/{model.json, meta.json, ...}` (`ml/README.md`).
- `GET /v1/models` - every directory with a readable `meta.json`, newest `createdAt` first: `Model` (+ `deployable`, `synthetic`, `metrics`, `thresholds`); `active/mode/activeOrgs` from `ab:model:active`.
- `POST /v1/models/{version}/activate {mode: shadow|active, activeOrgs?}` - verifies `sha256(model.json) == meta.sha256` (`422 model_integrity`), refuses `active` for `deployable: false` (`422 model_not_deployable`, shadow stays allowed), writes `ab:model:active` exactly as the Go registry marshals `contract.ModelRegistry` (`{"version","sha256","file":"model.json","mode"[,"activeOrgs"]}`, key order fixed, `activeOrgs` omitted when empty = every org; `*` allowed), publishes `{"type":"model.changed"}` on `ab:config:events`, audit `model.activate`.
- `GET /v1/models/{version}/shadow-metrics?from&to` (default last 7 days, all orgs) - over decision events with `model_version = version`: `events`, `agreementRate` (model verdict class allow/challenge/bot equals the rule-only class at the event's mode thresholds; rule-only log-odds = `log_odds` in shadow, `log_odds - model_log_odds` when applied), `meanAbsLogOdds`, `flipsToBot/flipsToHuman`, `labelled` (against `decision_labels`, accuracy at the balanced challenge threshold) and extras: `humans`, `bots`, `agreementWithFinal {model, rule}` (flagged = risk >= challenge threshold vs the request's final verdict) and `byMode.{strict,balanced,permissive}`: `humanFpRate`, `botRecall` (>= challenge), `botLevelRecall` (>= bot), each `{model, rule}`.

### Links
`tracking {clickId, clickIdParam (^[a-z][a-z0-9_]{1,31}$, default ab_cid), beacon}`, `canary` are accepted on create/update (`tracking` merges key by key on update), returned, audited and published in the `LinkConfig` (only when stored, so an M2 link publishes exactly as before). They are stored inside the existing `protection` JSON (no table change: the DB schema is not part of this task) and surfaced top-level. A `clickIdParam` colliding with a key of `appendParams` (case-insensitive) is `422 invalid_tracking`, also when `appendParams` changes later. `challengeType` omitted on create: `pow` for strict/balanced, `invisible` for permissive; omitted on update: the stored value is kept (stored links never change implicitly).

### Scopes
New API key scope `conversions:write` (`POST /v1/conversions`). `/v1/models*` is session-only (`403 api_key_not_allowed` for keys) and needs `users.platform_role = admin`.

## API security and alerts (T-038, architecture 16.6 / 16.7)

### Platform login hardening and breached passwords
- `POST /v1/auth/login` records every attempt (`lib/login-risk.ts`, Redis `ab:login:_platform:*`, all keys carry a TTL) and publishes a `LoginRiskEvent`
  on `ab.events.login.v1`. The event schema has no `source` field, so platform logins use `org_id = "_platform"` and operator logins (`POST /risk/login`) the org id.
  Usernames are HMAC'd (`login-user-v1` key derived from `AB_SESSION_SECRET`, per scope), the password only ever appears as `HMAC(login-spray-v1 key, password)[:8 bytes]` (16 hex chars, TTL 1 h).
- Responses stay generic (`401 Invalid email or password`; a lockout answers `429 rate_limited` + `Retry-After`, identically for unknown and known accounts).
  Lockouts are temporary only: account = 20 failures in 10 min (any ips) -> 15 min lock; ip = risk action `block` -> 15 min, `challenge` with `stuffing`/`spray` -> 5 min (velocity alone, i.e. one account being guessed, only raises the score). A success clears the failure streak (a typo never accumulates).
- HIBP: `lib/hibp.ts` queries `GET <AB_HIBP_API_BASE>/range/<first 5 hex of SHA-1>` with `Add-Padding: true` on register and accept-invite (400 `breached_password`; padding rows with count 0 ignored).
  `AB_HIBP_ENABLED` unset = on in prod, off in dev; a network/HTTP error accepts the password and logs a warning without it (fail open).

### Risk formula (shared by the platform login and `POST /v1/risk/login`)
`risk = min(100, sum(flag weights) + min(15, 3 * failures of this username in 10 min))`, weights `stuffing 45`, `spray 40`, `velocity 25`, `new_device 15`;
action `block` when risk >= 80, `challenge` when >= 40, else `allow`.
Flags (state per org, TTL 1 h unless noted): **stuffing** = >= 10 distinct usernames from one ip (or device id) with a success ratio < 0.2; **spray** = one password fingerprint across >= 5 usernames;
**velocity** = >= 30 observations from one ip in the current minute or >= 5 failures of one username in 10 min; **new_device** = the username has known devices (90 d, learned on success) and this device id is not one of them.

### Operator API
- `POST /v1/risk/login` (API key scope `risk:write`, per-key limit `AB_API_KEY_RATE_LIMIT`; sessions: member+): `ip` is hashed with the shared `ipHash`, or `ipHash` is used as given; `passwordFingerprint` is an opaque operator-side keyed hash that is HMAC'd again and truncated; `deviceId`/`userAgent` are keyed-hashed.
- `GET /v1/analytics/login-risk`: totals, flag counts and a gap-filled series (hourly up to 2 days, else daily) over `login_risk_events`.

### Alerts
- Tables `alert_channels`, `alert_rules`, `alert_events`, `alert_deliveries` (migration `0002_t038_alerts`). Channel secrets (webhook signing secret, Telegram bot token) are AES-256-GCM encrypted with a key derived from `AB_SESSION_SECRET` (`alert-channel-v1`) and never returned (`secretSet`); a webhook created without `secret` gets a generated one, returned once.
- Routes: reads = any role; writes (rules/channels create, update, delete, test-send) = admin+. API key scope `alerts:write` covers every method under `/v1/alerts` (the key acts with its creator's current role, so writes still need admin+). Test-send: 10 per minute per org.
- Evaluator (`modules/alerts/service.ts`): `startAlertWorker` (started by `server.ts` when `AB_ALERTS_ENABLED=1`) ticks every `AB_ALERTS_INTERVAL_MS` (60 s); the replica that wins the Redis lock `ab:alerts:lock` (`SET NX PX 0.8*interval`) runs one pass.
  A firing claims `last_fired_at` with a conditional UPDATE (cooldown), stores an event and delivers to every enabled channel of the rule. Rules read the fact layer (`factsQuery`, exact over raw rows for windows <= 48 h, rollups beyond) of the org (and link, when set); the window is `[now - windowSeconds, now)`, "baseline" = the `baselineWindows` equal windows before it.

| rule type | threshold (defaults) | fires when |
|---|---|---|
| `bot_rate_spike` | `minFinals 50`, `rate 0.5` | finals >= minFinals and bots / finals >= rate |
| `traffic_spike` | `minClicks 100`, `factor 3`, `baselineWindows 4` | clicks >= minClicks and >= factor * max(1, baseline mean) |
| `new_asn_flood` | `minClicks 100`, `lookbackDays 7` | an ASN with >= minClicks clicks in the window and none in the lookback before it (raw `decision_events`) |
| `honeypot_hits` | `count 10` | honeypot events >= count |
| `canary_hits` | `count 1` | `l8.canary.hit` requests >= count |
| `challenge_fail_spike` | `count 20`, `rate 0` | challenge-phase failures >= count and failures / (failures + passes) >= rate |
| `credential_stuffing` | `count 10` | `login_risk_events` of the org flagged `stuffing` or `spray` >= count |
| `verified_agent_drop` | `minBaseline 20`, `dropRatio 0.5`, `baselineWindows 4` | baseline mean verified-agent clicks >= minBaseline and current <= baseline * (1 - dropRatio) |
| `bot_conversions` | `count 1` | conversions with a bot verdict whose conversion time is in the window >= count |

- Webhook: `POST` JSON `{id, type: "alert.fired"|"alert.test", ts, rule, summary, data}` with `X-Antibot-Signature: t=<unix>,v1=<hex HMAC-SHA256(secret, t + "." + body)>` (test vector `test/fixtures/t038/webhook-signature.json`), 3 attempts (delay `AB_ALERTS_RETRY_BASE_MS` then 2x), `AB_ALERTS_TIMEOUT_MS` per attempt, redirects never followed.
  HTTPS only; plain http only for `localhost` / loopback with `AB_ENV=dev`. **SSRF guard** (`alerts/delivery.ts`): at create/update (no DNS) and again on every attempt (DNS, any resolved address) outside dev: refuse non-https, credentials in the URL, `localhost`/`.local`/`.internal`/single-label hosts and private (10/8, 172.16/12, 192.168/16), loopback, link-local/metadata (169.254/16, fd00:ec2::254), CGNAT, multicast, documentation and mapped/NAT64 forms; the socket connects only to the validated addresses (no rebinding window). A refused target is a permanent failure (1 attempt, `error: blocked_address`).
- Telegram: `POST <api base>/bot<token>/sendMessage {chat_id, text}`; the base is `https://api.telegram.org` unless `AB_ENV=dev` and `AB_TELEGRAM_API_BASE` is set (tests). Delivery errors are short codes (`timeout`, `connection_failed`, `http_<status>`), never raw messages. Payloads carry counts, rates, link ids and ASNs only.

### Tests (T-038)
`AB_TEST_REDIS_URL=redis://localhost:6379/9 npm test -w @antibot/api`. `t038-unit` (HIBP fake range server, signature vector, SSRF table, retry/backoff, formula), `t038-login` (stuffing, spray, typo, lockouts, events, no secrets in logs/Redis), `t038-risk` (every flag exactly, privacy, scopes, per-key limit, analytics), `t038-alerts` (every rule type with firing and just-below controls on an isolated ClickHouse database `ab_t038_a*`, cooldown, atomic claim, lock, Telegram/webhook fakes, RBAC matrix). Nothing reaches the network (HIBP, Telegram and webhooks are local fakes; `makeEnv` defaults `AB_HIBP_ENABLED=0` and an unreachable NATS).


## T-055 additions (security, privacy, data path)
- **Decision log speed (M2 fix 16).** `GET /analytics/decisions` pages through `decisionPage` (`src/clickhouse/decision-log.ts`): the request-phase rows are read in descending time windows (10 min, then x4 up to 7 d and 30 d) and the scan stops when the page is full, instead of one `ORDER BY ts DESC LIMIT n` over 30 days (which sorts the whole org range). Migration `006_decision_log_projection.sql` adds the projection `p_log` (`ORDER BY org_id, ts, event_id`) so each window is a tight range scan whatever the number of links; `runMigrations` materializes it on existing parts in the background (`ensureLogProjection`, idempotent). Benchmark: `AB_CLICKHOUSE_DB=ab_t055_x npx tsx scripts/bench-decisions.ts --org <id> [--link <id>] [--legacy] [--migrate]` (refuses databases not named `ab_t0NN_*`).
- **Exact rollup `unresolved` (M2 fix 17).** The rollup path adds a raw-row correction for requests whose click and final verdict fall on different sides of the rollup window edges, so raw and rollup agree exactly (`test/t055-rollup-unresolved.test.ts`).
- **Key rotation.** `AB_TOKEN_KEY_PREV` (optional): click ids signed with the previous token key still verify on `POST /conversions` during a rotation window. The edge honours the same variable (`edge/internal/server/keyring.go`). See `docs/runbook.md` section 5.
- **Production start-up check.** `assertProductionSecrets` (server and ingest): with `AB_ENV=prod` the process refuses to start while `AB_SESSION_SECRET`, `AB_TOKEN_KEY`, `AB_IP_HASH_KEY` or `AB_CLICKHOUSE_PASSWORD` equal the published dev defaults.

## External CAPTCHA setting (T-061, architecture 18.2)
`GET /org` returns `captcha {provider, siteKey, secretSet, minScore, useForInteractive}`; `PATCH /org` (owner/admin) accepts `pooling` and/or `captcha {provider, siteKey, secret (write-only), minScore, useForInteractive}`. The secret is stored in `orgs.captcha_secret_enc` (AES-256-GCM, HKDF key from `AB_CAPTCHA_KEY`, purpose `captcha-secret-v1`), never returned and never audited (`org.captcha_change` records provider, site key and whether a secret is set/changed). A provider needs a site key and a secret (`400`); a provider change needs both anew in the same request (`400 captcha_site_key_required` / `captcha_secret_required`), since a kept secret of another provider would fail open on every check; without `AB_CAPTCHA_KEY` the API answers `409 captcha_key_missing`; `none` deletes the secret. The edge reads `ab:orgcfg:captcha:{orgId}` (`secretEnc` only), published on change and by the startup resync. Migration `drizzle/0004_t061_captcha.sql`; ClickHouse `007_m5_captcha.sql` adds `captcha_provider`, `captcha_status`, `interactive_reason`. Test: `AB_TEST_REDIS_URL=redis://localhost:6379/15 npm test -w api -- org-captcha`.

## Observability (T-053)

`src/telemetry/`: `metrics.ts` (`ab_api_request_duration_seconds{method,route,status}` + process metrics, served on the private `AB_API_METRICS_ADDR` listener, default `:9465`, empty disables), `tracing.ts` (OpenTelemetry Node SDK, started from `server.ts` / `workers/ingest.ts` before the app loads; fully off without `OTEL_EXPORTER_OTLP_ENDPOINT`), `scrub.ts` (strips IPs, UAs, headers, query strings from exported spans), `ingest-trace.ts` (links ingest spans to the edge via the NATS `traceparent` header). Ingest also exposes `ab_ingest_batch_size`. See `docs/observability.md`.
