# M4 integration notes (T-056 part 2)

Isolated compose project `abm4` (host ports +40000, `AB_PUBLIC_BIND=127.0.0.1`), headless browsers only. The live project `antibot` was not touched.
The host was heavily loaded (the edge image build alone took > 40 min), so timings are pessimistic.

## 1. M2 -> M4 upgrade rehearsal (legacy-container-name path)
Setup: tag `m2` worktree (`.worktrees/t056b-m2`), infra containers with the fixed names `abm4-redis`, `abm4-postgres`, `abm4-nats`, `abm4-clickhouse`, restart policy `no`.
After a Docker Desktop restart the data volumes were empty, so the M2 side was re-seeded (`seed`, `seed-events --days 7 --per-day 1000`). Then `docker compose -p abm4 stop` (m2 file) and
`bash scripts/bootstrap.sh` from the `t056b` tree with the same `.env` (copied). Fixed window `2026-11-26T00:00:00Z .. 2026-12-03T00:00:00Z`
(`upgrade-before.json`, `upgrade-after.json`, `scripts/m4-upgrade-snapshot.mjs`).

| | before (m2) | after (t056b) |
|---|---|---|
| CH `decision_events` | 7000 | 7000 |
| CH `decision_rollup` / `decision_rollup3` | 6667 / - | 6667 / 6667 (backfilled) |
| CH `decision_signal_rollup` / `..rollup3` | 2138 / - | 2138 / 2138 |
| CH `decision_hourly`, `decision_labels`, `conversions`, `login_risk_events` | 0, 0, -, - | 0, 0, 0, 0 |
| Postgres users / orgs / memberships / links | 2 / 2 / 2 / 4 | 2 / 2 / 2 / 4 |
| Postgres audit_log / drizzle migrations | 4 / 2 | 5 / 4 |
| overview clicks / human / bots / challenged / passed / whitelisted / verifiedAgents | 6860 / 5485 / 1191 / 222 / 99 / 62 / 61 | identical |
| signals top 10, decision-log page 1 (25 rows) | - | JSON-identical to before |

Proofs:
* ClickHouse: bootstrap step 2c logged `clickhouse migrations applied statements=27` and `upgrade: ClickHouse migrations applied`; 005 (`conversions`, `login_risk_events`, `decision_rollup3`, `decision_signal_rollup3` + MVs, guarded `005_rollup3_views.sql`) and 006 (`PROJECTION p_log` on `decision_events`, present in `SHOW CREATE TABLE`) applied.
* Postgres: migrations 2 -> 4 (alerts tables: `alert_channels/rules/events/deliveries`, `abuse_reports`; pooling: `orgs.pooling` default `consume`).
* `.env`: only appended keys (`AB_BOTAUTH_FETCH`, `AB_DECOY_GENERATED`, `AB_HIBP_ENABLED`, `AB_INTERACTIVE_ENABLED`, `AB_MODEL_DIR`, `AB_POW_ALG`, `AB_POW_ARGON_BITS`, `AB_POW_SHA_BITS`, `AB_SENSOR_VARIANTS`); `diff` of the sorted files shows no changed/removed line.
* Infra containers were recreated under compose names `abm4-{redis,postgres,nats,clickhouse}-1`, all `restart: unless-stopped` (`docker inspect`); the fixed-name legacy containers are gone.
* Volume `abm4_models` present, mounted read-only in edge and api; edge `ab_sensor_variants_loaded 64` / `promised 64`, `/readyz {"nats":true,"redis":true,"sensorVariants":true}`.
* All 8 containers healthy.

## 2. Helm
`scripts/ci/helm-check.sh` with local schemas (`KUBECONFORM_SCHEMAS`, 12 files curled from yannh/kubernetes-json-schema v1.33.0-standalone-strict into `.tools/schemas`; the default `-schema-location` still hangs on this host): lint min/prod/dev clean; 6 renders (3 values x with/without `--is-upgrade`) 23-29 resources, 0 invalid; 6 negative tests and the rendered-chart assertions pass. Fix: the "unknown key" negative test grepped `additional properties`, helm says `Additional property` (script now matches `additional propert`).

## 3. M4 end-to-end on abm4
Driver: `scripts/m4-e2e.mjs` (ports +40000, headless Chromium + quic-go, evidence JSON under `docs/reports/m4/integration/`). Edge on `AB_POOL_MIN_ORGS=3` (contract default).

| Step | Result | Evidence |
|---|---|---|
| PoW (ladder, requestId across request/sensor/challenge, clearance v2) | pass (earlier run) | `e2e-evidence-pow-puzzle-deception-tracking.json` |
| Deception (generated decoy maze, canary) | pass (earlier run) | same file |
| Honeypot engines | pass (earlier run) | `e2e-evidence-honeypot-engines.json` |
| Tracking (click id, pixel, postback conversions, beacon rejections) | pass except the landing-page beacon, see below | `e2e-evidence-puzzle-tracking.json` |
| Credential lockout, alerts | pass (earlier run) | `e2e-evidence-credential-alerts-honeypot-engines.json` |
| HTTP/3 via quic-go | pass (earlier run) | `e2e-evidence-h-pooling.json`, `log-e2e-m3*.txt` |
| ACME against Pebble | pass (earlier run) | `log-acme-pebble.txt` |
| Pooling (3 contributors -> consumer; 2 -> nothing) | pass with a 250 ms collector budget; see 3.1 | `e2e-evidence-pooling-contract-3orgs.json` |
| Puzzle (interactive, strict, still CHALLENGE after PoW) | pass, see 3.2 | `puzzle-page.png`, `e2e-evidence-puzzle-tracking.json` |
| Landing-page beacon | open, see 3.3 | - |
| Forced-QUIC headless Chromium | not attempted in the time box; limitation: h3 is proven by quic-go (above) | - |
| `botid` (PAT / Web Bot Auth), `model` | not run here: covered by the final matrix | - |

### 3.1 Pooling: root cause of the earlier failure
* Contract case (architecture 17.3, Score = min(1,(n-2)/3), fires at n >= MinOrgs=3): with orgs A, B and D contributing for one IP, org C (consume) sees nothing before the threshold and nothing with two other orgs, and `l8.pool.flagged` (points 0.3 = score 1/3) with three. The Redis aggregate (`ab:pool:ip:<22 char id>`) holds only 11-character org tags and ms-scaled scores, no raw ip or org id.
* The previous "half the calls fail" was not a pooling bug. With the default 25 ms I/O collector budget (`DefaultCollectorTimeout`) on this loaded host every I/O collector timed out: `ab_edge_collector_errors_total` l8pool 14/14, l1ip 10/12, l1proxy 11/12, l8nav 10/12, l8trap 11/14 (all recorded at exactly the budget, i.e. timeouts); the edge request-phase decision averaged about 1 s. Redis itself was fast (`redis-cli --latency` from the compose network: avg 0.6 ms, max 4-9 ms); the host had ClickHouse at 200 % CPU and another worker's test suites running. (The previous worker's 250 ms experiment is not conclusive: it ran with MinOrgs=2, where the signal scores 0.)
* With `AB_DECISION_COLLECTOR_TIMEOUT_MS=250` (experiment only, reverted afterwards) errors dropped to l8pool 3/10, l1ip 1/10, and `l1.asn.residential` appeared in the decisions. Timeouts also changed verdicts: with the 25 ms budget three contributing orgs left only two members in the aggregate (a degraded decision is not always a BLOCK/DECEIVE, and only those are reported); with 250 ms all three were present.
* Side effects of timeouts seen: a request-phase CHALLENGE at risk 15.6 (strict) caused by the degrade margin, not by risk (see 3.2).
* Proposal (no contract change made): (a) MinOrgs=2 is accepted by `edge/internal/config/pool.go` (range 2..100) but Score(2) = 0, so the signal is invisible; restrict the range to >= 3 or define Score as min(1,(n-1)/3). (b) Document the 25 ms budget as the tuning knob for slow Redis paths (Docker Desktop / loaded hosts) in `docs/deploy.md`; consider a per-collector budget or `Score` of degraded collectors in the dashboard, since 90 % timeouts silently turned the protection off.

### 3.2 Puzzle
Contract (16.3 step 3): after PoW the puzzle is shown only if the challenge-phase decision is still CHALLENGE, `challengeType = interactive`, `AB_INTERACTIVE_ENABLED=1` and mode is not permissive; an ambiguous result otherwise is ALLOW. The earlier failure was a test artefact: with starved collectors the request phase reached CHALLENGE through the degrade margin at risk 15.6, and the challenge phase (collectors working) was below the strict threshold 30, so ALLOW was correct. The step now uses a datacenter address (`l1.asn.datacenter` 2.88) and a link-level weight override of `l2.headers.order_mismatch` to 1 (0.9 points): risk 57.2 (>= 30 challenge, < 60 bot) in both the request and the challenge phase, the puzzle page is served (`#ab-slider`, accessible alternative link present), and a permissive link never serves it. No code change was needed. Screenshot: `puzzle-page.png`.

### 3.3 Landing-page beacon (open)
In the last good run the beacon script was fetched (`GET /__ab/b.js`, SRI + crossorigin) but no `POST /__ab/b/collect` followed; the server-side handler (`edge/internal/server/track.go`) and the forged-cid / wrong-Origin / replay paths behave as specified (metric deltas in the tracking evidence). The in-page code (`sensor/src/beacon/collect.ts`) only sends on `pagehide`/`visibilitychange` or after 30 s, and sendBeacon from headless Chromium during a navigation to `about:blank` is the suspect. The re-run at the end hit the loaded host (landing page not reached within the step's wait) and could not be completed in the time box. Needs a re-run on a quiet host with a real navigation away and a longer wait.

### 3.4 Driver changes
Pooling step: three contributors, below-threshold and contract case, collector metrics before/after, aggregates with org tags; puzzle step: default weight override and screenshot; `browser.close()` and link cleanup are time-boxed and the process exits explicitly (the driver used to hang after the last step on this host).
