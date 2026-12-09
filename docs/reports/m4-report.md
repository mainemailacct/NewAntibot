# ANTIBOT Milestone 4 report (T-042)

Date 2026-12-07, branch `milestone-3` (single branch for M3 + M4). Machine: Windows 11, Intel i7-1185G7 (4C/8T), 16 GB RAM, Docker Desktop. The live stack (compose project `antibot`) runs on the standard ports; M4 integration work used an isolated project `abm4` (host ports +40000). Written from existing evidence files only; nothing was re-run for this report.

**Status and honesty.** No headed (visible) browser run was done for M4, because the user did not release the machine. Everything about browsers is therefore headless or driven by a Go/Python client. Not captured: HTTP/3 from normally launched Edge/Chrome/Firefox and from iPhone Safari (fix-list 12). Every "not measured / not done" item is listed in section 12. Numbers come from the evidence files named in each section; where two sources differ this is said.

## 1. What was built in M4 (architecture section 17)
| Area (section) | Built | Task |
|---|---|---|
| 17.1 HTTP/3 + QUIC | `quic-go/http3` listener on UDP at the HTTPS address, `Alt-Svc` on TCP responses, `transport` (`h1`/`h2`/`h3`) on every decision, Initial-packet capture (RFC 9001 secrets, v1 and v2) giving `ja4q` and `qtp`, signals `l1.quic.library` and `l1.quic.profile_mismatch`, per-source budget on capture | T-050 |
| 17.2 ACME | CertMagic on-demand TLS for verified custom domains only, Redis storage with AES-256-GCM encrypted keys (`AB_ACME_STORAGE_KEY`), per-host status published as `tls` on the domain resource, Pebble test | T-051 |
| 17.3 Pooling | Org setting `pooling` (`off`/`consume`/`contribute`, default `consume`), `PoolReport` on NATS `ab.pool.v1`, hashed Redis aggregates, signal `l8.pool.flagged` | T-052 |
| 17.4 Observability | OpenTelemetry tracing in edge, API and ingest; new edge metrics (`ab_signal_hits_total`, `ab_decisions_total`); API/ingest `/metrics`; compose profile `observability` (collector, Prometheus, Tempo, Grafana) with six dashboards and example alert rules (`infra/`) | T-053 |
| 17.5 Deployment and CI | Helm chart `infra/helm/antibot`, Terraform module and example `infra/terraform`, `.github/workflows/ci.yml`, `release.yml`, `dependabot.yml`, `scripts/ci/*` | T-054 |
| 17.6 Scale | Decision-log projection (`PROJECTION p_log`, migration 006), per-device CGNAT flag decay, pipelined collector reads, Redis pool size / read-URL settings | T-055 |
| 17.7 Security and privacy | ASVS 4.0 L2 checklist, STRIDE threat model, licence inventory, privacy notice template and DPIA notes, runbook, 14 findings of which most fixed | T-055, T-056 |
| Integration | M2 to M4 upgrade rehearsal, M4 end-to-end driver `scripts/m4-e2e.mjs`, fix-list items 2-4, 7, 10, 11, 13, 14 | T-056 |

Not built: the section 17.6 load suite directory `testing/load/` does not exist in the repository; the load numbers in section 8 come from inline k6 runs in T-042c. Multi-region federation is documented, not built (as specified).

## 2. Upgrade M2 to M4
### 2.1 Rehearsal (isolated `abm4`, `docs/reports/m4/integration-notes.md` section 1)
Seeded M2 stack (7000 decision events), stopped, then `scripts/bootstrap.sh` from the M4 tree with the same `.env`. Window 2026-11-26..2026-12-03 (`upgrade-before.json`, `upgrade-after.json`).
| | before (M2) | after (M4) |
|---|---|---|
| ClickHouse `decision_events` | 7000 | 7000 |
| `decision_rollup` / `decision_rollup3` | 6667 / - | 6667 / 6667 (backfilled) |
| `decision_signal_rollup` / `..rollup3` | 2138 / - | 2138 / 2138 |
| Postgres users / orgs / memberships / links | 2 / 2 / 2 / 4 | 2 / 2 / 2 / 4 |
| Postgres audit_log / drizzle migrations | 4 / 2 | 5 / 4 |
| Overview totals, signals top 10, decision-log page 1 | | identical, JSON-identical |

ClickHouse migrations 005 and 006 (27 statements) applied, Postgres migrations 2 to 4 (alerts tables, abuse reports, `orgs.pooling`). `.env` only had keys appended. Infra containers were recreated under compose names with `restart: unless-stopped`; models volume read-only; edge `ab_sensor_variants_loaded 64 / promised 64`; 8 containers healthy.

### 2.2 Live upgrade (T-042a, `docs/reports/final/T-042a.md`, `upgrade-live-{before,after}.json`)
Live stack, window 2026-11-20..2026-12-01: `decision_events` 475,463 before and after, rollups 17,997 / 17,997, signal rollups 19,431, hourly 13,990, labels 1,038, Postgres users/orgs/memberships/links/api_keys 6/2/2/14/5, overview totals (clicks 287,462, human 68,969, bots 189,123, challenged 35,962, passed 363, whitelisted 215, verified 242) **identical**; signals top 10 and decision-log page 1 JSON-identical. audit_log 1112 to 1113 (the upgrade's own entry); migrations 2 to 4. One transient ClickHouse recreate retry (attempt 2 succeeded, no data loss). All 8 containers healthy, all `restart: unless-stopped`, legacy container names replaced, volumes kept, readyz all true, Alt-Svc `h3=":8443"`, STUN and 8443/udp published. Note: the rollup3 tables already held rows equal to rollup before the upgrade, so no backfill was visible on the live stack (the rehearsal shows the backfill).

## 3. HTTP/3 and QUIC
* **Alt-Svc and transport.** TCP response: `Alt-Svc: h3=":48443"; ma=86400` (`docs/reports/m4/integration/e2e-evidence-h-pooling.json`). A quic-go HTTP/3 client reached the edge, the decision carried `transport=h3` and `l1.quic.library` (action ALLOW, risk 23.1 in the dev decision). Logs: `log-e2e-m3a.txt`, `log-e2e-m3b.txt`.
* **Profiles** (`decision/signals/l1quic/profiles.json`, captured 2026-12-01, source notes per entry): headless Chromium 159 and Edge 157 (identical `ja4q q13d0311h3_55b375c5d22e_653d80c3fe9d`, `qtp a953f7839525`, same QUIC stack), Firefox 159 (Initial packet only: the dev certificate was rejected, so Firefox fell back to HTTP/2; `ja4q q13d0315h3_...`, `qtp d6724ec3b9e9`), library profiles quic-go v0.66.0 and aioquic 1.9.2.
* **Gaps (fix-list 12).** Not captured: Safari/WebKit, Chrome/Firefox on Android and iOS, curl-h3 (local curl has no HTTP/3), quiche, ngtcp2, msquic; `l1.quic.profile_mismatch` stays silent for UA families without profiles. The browser profiles come from headless launches, not from normally launched Edge/Chrome/Firefox or iPhone Safari.
* **Forced-QUIC headless Chromium** was **not achieved**: the earlier evidence file `e2e-evidence-h-pooling.json` records the check "forced-QUIC headless Chromium reached the edge over h3" as failed (no h3 responses seen by CDP), and it was not retried in the time box. HTTP/3 is therefore proven by the quic-go client only, on the E2E side.
* **Costs.** `ParseInitial` 3.5 us, `ObserveInitial` 0.1 us, `l1quic` collector 0.8 us (T-042c). Wrapping the UDP `PacketConn` disables quic-go batched reads/ECN/GSO on that socket; the effect on HTTP/3 throughput was **not measured** (fix-list 9). A per-source token bucket and global budget on Initial decryption exist (fix-list 10).

## 4. ACME on Pebble
Test `TestPebbleE2E` (`docs/reports/m4/integration/log-acme-pebble.txt`, run 2026-12-03, PASS in 7.0 s): host `e2e-one.test` (verified) obtained a certificate in 5.9 s (one `Issued certificate` line in the Pebble log, as expected); a host whose validation fails (`e2e-fail.test`) was logged as a failed issuance with retry-after (backoff); hosts without a verified `ab:domain:{host}` record were refused (result map `refused:2`) and caused no CA request (`challengeRequests A=0` for the unverified organisation). Private keys in Redis are encrypted with `AB_ACME_STORAGE_KEY` (AES-256-GCM). ACME is off in the dev compose (`AB_ACME_ENABLED=0`). Never run against a public CA. The test also runs as the `acme-pebble` CI job, which has not yet run on GitHub (section 7).

## 5. Pooling
Evidence: `e2e-evidence-pooling-contract-3orgs.json` (run 2026-12-07), integration notes section 3.1.
* **Contract case** (architecture 17.3, default `AB_POOL_MIN_ORGS=3`): org A contributes (`PATCH /org`, 200), consumer C sees nothing before any report, nothing with one and with two other orgs, and `l8.pool.flagged` (0.3 points, score 1/3) once three other orgs flagged the IP. The Redis aggregate `ab:pool:ip:<22-char id>` holds only 11-character org tags and scaled scores: no raw IP, no org id (check "the pool holds hashed ids only" passes).
* **The earlier failure was the collector budget, not pooling.** On the loaded host the default 25 ms I/O collector budget timed out nearly every collector (`ab_edge_collector_errors_total` l8pool 14/14, l1ip 10/12, l1proxy 11/12, l8nav 10/12, l8trap 11/14); request-phase decisions averaged about 1 s while Redis itself answered in 0.6 ms on average. With 250 ms (experiment only, reverted) errors fell to l8pool 3/10, l1ip 1/10. Timeouts also changed verdicts (a degraded decision can drop pool reports). Documented in `docs/deploy.md` ("Collector time budgets"). The 3-org evidence file itself still shows `ab_edge_collector_errors_total{collector="l8pool"} 3`, so that run was also not error-free.
* **Contradiction to note.** The older file `e2e-evidence-h-pooling.json` shows the pooling check failing ("org C sees l8.pool.flagged once two other orgs flagged"); that run used `MinOrgs=2`, where `Score(2)=0`. The integration notes explain it; the newer 3-org file is the one that passes.
* **Proposal (contract change, not made; fix-list 19):** `AB_POOL_MIN_ORGS` accepts 2 but `Score(2)=min(1,(2-2)/3)=0`, so with 2 the signal is invisible. Either restrict the range to >= 3 or use `(n-1)/3`. Also consider surfacing degraded-collector rates in the dashboard, since 90 % timeouts silently disabled the protection.
* The window-free matrix (T-042b) did not include a pooling scenario; the contract case rests on the M4 E2E alone.

## 6. Observability
Screenshots (headless Playwright on isolated project `abobs`, Grafana dashboards provisioned from `infra/grafana/dashboards/`), `docs/reports/m4/observability/`:

![Edge overview](m4/observability/edge-overview.png)
![Decisions](m4/observability/decisions.png)
![Signals](m4/observability/signals.png)
![Sensor and challenge funnel](m4/observability/funnel.png)
![Ingest and NATS](m4/observability/ingest-nats.png)
![API](m4/observability/api.png)
![Trace edge to ingest (Tempo)](m4/observability/trace-edge-ingest.png)

The screenshots come from a short generated traffic burst, so panels show one spike; for example the Signals page has data in layers 1 and 2 and "No data" for layers 3+ (only request-phase traffic was generated). They show that the pipeline works (metrics, Prometheus, Tempo, trace across edge and ingest), not production load behaviour.

**Tracing overhead** (T-042c, wire benchmark of the edge decision path, median of 5, quiet machine): tracing off 27.5 us, ratio 0 30.5 us (+3.0 us, inside the architecture budget of +5 us), ratio 1 36.4 us (+8.9 us). Default production ratio is 0.01. Metrics: edge `ab_signal_hits_total`, `ab_decisions_total`, API/ingest `/metrics` (fix-list 6: whether the chart enables API `/metrics` by default was left to T-053/T-056; status unverified here, see section 12).

## 7. Deployment and CI validation
* **Helm** (`scripts/ci/helm-check.sh`, integration notes section 2): `helm lint` clean for min/prod/dev values; 6 renders (3 values x with/without `--is-upgrade`) of 23-29 resources, **kubeconform 0 invalid** (Kubernetes 1.33 strict schemas, **using local schema files**); 6 negative tests and rendered-chart assertions pass. The default kubeconform schema fetch hung on this host (fix-list 5), so the default path is unverified here.
* **Terraform** module and example exist under `infra/terraform`; `terraform fmt`/`validate` are part of CI. I found no run output for them in the evidence reviewed, so they are not claimed as validated here.
* **kind smoke deploy: NOT completed** (fix-list 1). `kind load docker-image` of the 305 MB api image did not finish in about 15 minutes on Docker Desktop. The chart has therefore never been installed on a real cluster: read-only root filesystem on api/dashboard and the pre-install/pre-upgrade hook Jobs are untested at runtime. `scripts/ci/smoke-kind.sh` and the `kind-smoke` job exist.
* **CI** (`.github/workflows/ci.yml`: go, node, sensor, selftest, helm, terraform, workflows, acme-pebble, images, kind-smoke; `release.yml` for tags with multi-arch images, SBOM and provenance): **never run on GitHub because nothing is pushed**. The repository placeholder is `YOUR-ORG/antibot`. All jobs are written to be window-free.
* Compose: infra services now have `restart: unless-stopped` (fix-list 7), the dashboard takes `AB_API_URL` at runtime (3), build stages use `--platform=$BUILDPLATFORM` (4).

## 8. Load and performance (T-042c, quiet machine, `docs/reports/final/T-042c.md`, raw in `docs/reports/m3/perf-final/`)
CPU before each block 4-28 % (mostly 6-15 %); other applications were not stopped; k6 ran in Docker (NAT) on the same host.
| Item | Target | Measured | M2 |
|---|---|---|---|
| `BenchmarkDecide` (request phase) | < 50 us | 26.6 us (53 allocs); wire 22.8 us | 30.1-32.8 us |
| `BenchmarkDecideSensorPhase` | < 80 us | 20.2 us; wire 21.6 us | 23.6-24.2 us |
| Model off / active (test model) | | 40.9 / 44.3 us | |
| Tracing off / ratio 0 / ratio 1 | | 27.5 / 30.5 / 36.4 us | |
| Collectors l1ip / l1tls / l1quic / l2http / l4 / l5 | | 2.1 / 2.7 / 0.8 / 4.1 / 1.2 / 1.4 us | |
| QUIC `ParseInitial` / `ObserveInitial` | | 3.5 / 0.1 us | |
| `PowVerifyCPU` / `Argon2Verify` | | 8.7 us / 0.81 ms | |

| k6 run (live edge, 60 s unless noted) | req/s | errors | edge decision p99 (histogram bucket) | M2 |
|---|---|---|---|---|
| Request phase, 64 VUs | 2,348 | 0 % | <= 50 ms (mean 6.6 ms); k6 p50/p99 21.5/86.9 ms | 1,822 req/s |
| Sensor phase, 32 VUs | 1,152 | 0 % | <= 10 ms; collect mean 22.6 ms | 883 req/s |
| Sensor phase, 4 VUs, 40 s | 313 | 0 % | <= 1 ms; collect mean 6.4 ms | |

Fix-list 8 closed: no regression, targets met with 2-4x headroom.
**Not done / not measured:** HTTP/3 throughput (fix-list 9); the section 17.6 scenarios challenge-verify, beacon and mixed profile as k6 runs; sustainable req/s per edge core and p50/p99 at 80 % of saturation; pprof profiles; challenge-phase benchmark; p99 against real Redis for beacon/PoW (their benchmarks use in-process stores). The k6 runs are also Docker-NAT and single-host, so absolute numbers are not capacity claims.
**Matrix timings (T-042b):** PoW solve p50 270 ms, p95 774 ms, max 1182 ms (n=45; guardrail 1.5 s).

## 9. Scale: decision-log projection (section 17.6)
Target < 300 ms for the 30-day page. T-055 (synthetic 10.2 M rows, loaded host): 11.2 s before, **0.34 s** after (min 0.23 s). T-042c (live data, `GET /v1/analytics/decisions?limit=50`, 5 repeats): 1 d median 0.296 s, 7 d 0.283 s, 30 d **0.291 s** (min 0.272 s). The live window holds only 472 k requests (about 223 k written by the k6 runs), so this does not exercise the 10 M-row case; the two sources measure different data sizes and are not directly comparable. The roughly 0.28 s floor is per-call overhead (session/auth and merge query). Result: target met on live data; the 10 M re-measure on a quiet machine was not repeated (fix-list 16).

## 10. Security and privacy review summary (`docs/security/checklist.md`)
14 findings (F-1 to F-14), checklist ASVS 4.0 L2.
* **Fixed with tests:** F-1 Go 1.26.5 stdlib advisories (toolchain 1.26.11, govulncheck clean), F-2 production refuses dev secrets, F-3 `AB_TOKEN_KEY` dual-key window (`AB_TOKEN_KEY_PREV`), F-5 edge server timeouts and `MaxHeaderBytes`, F-7 dashboard CSP/HSTS/headers (verified on a production build 2026-12-07), F-9, F-11 (SSRF ranges), F-12 (erasure covers conversions, login risk, labels, flag state), F-14 (per-device CGNAT flag).
* **Risk-accepted / open:** F-3 `AB_SESSION_SECRET` without a dual-key window (rotation forces TOTP re-enrolment), F-4 zod and drizzle-orm advisories (semver-major upgrades; API protected by body limits; harness-only chain does not ship), F-6 no absolute session lifetime, F-8 Redis/NATS unauthenticated in dev compose (production hardening in the runbook), F-10 base images tag- not digest-pinned, F-13 public `/docs` (accepted).
* **Partial items:** password minimum 10 vs ASVS 12 (HIBP on), 14.4.x headers: **the edge sends no HSTS** (grep of `edge/` finds none; operators must set it at their TLS terminator or this must be added) *(2026-12-07 note: fixed in M5 (T-060), `AB_EDGE_HSTS`)*, container hardening (`cap_drop`, `no-new-privileges`, read-only FS, resource limits) proposed for the chart and not verified at runtime.
* **Privacy.** Hash-only storage (ipHash, deviceHash); pooling shares only HMAC ids of IP/device/kid and 11-char org tags, default is `consume` (share nothing), `contribute` is an opt-in explained in `docs/privacy/privacy-notice-template.md`; erasure endpoint covers all event tables; logs hold no raw IPs. The ML model is not active, so no model-based processing happens in the live stack.
* T-055's own full API test runs never completed; the later runs passed (API 502/502 in `check.sh`, T-042c).

## 11. Production-readiness checklist
| Item | Status | Note |
|---|---|---|
| HTTP/3 serving + Alt-Svc | Done | quic-go client proven; real browsers not captured |
| QUIC fingerprint profiles | Partial | Chromium/Edge/Firefox (headless), quic-go, aioquic; Safari/mobile/curl/quiche/ngtcp2/msquic missing |
| HTTP/3 throughput | Not measured | fix-list 9 |
| ACME on-demand TLS | Done on Pebble | not tested against Let's Encrypt staging/production |
| Pooling | Done (contract case) | MinOrgs=2 pitfall open; depends on collector budget |
| Observability stack | Done | screenshots from short traffic; alerts rules not exercised |
| Tracing overhead | Done | +3.0 us at ratio 0 |
| Helm chart | Partial | lint + kubeconform with local schemas; never installed on a cluster |
| Terraform module | Partial | present; no validation output reviewed here |
| CI on GitHub | Not run | nothing pushed; first run may reveal issues (kubeconform default schema fetch, kind smoke) |
| Release images (multi-arch, SBOM) | Not run | `release.yml` untested |
| M2 to M4 upgrade | Done | rehearsal and live, identical numbers |
| Restart policy / bootstrap | Done | fix-list 7 |
| Decision-log performance | Met on live data | 0.29 s; 10 M rows 0.34 s (T-055) |
| Request/sensor latency | Done | 26.6 / 20.2 us |
| Dependency audit | Partial | Go clean; npm zod/drizzle accepted (F-4) |
| Secrets rotation | Partial | `AB_TOKEN_KEY` dual-key; session secret disruptive |
| Edge HSTS | Gap | not sent by the edge *(fixed in M5 (T-060), `AB_EDGE_HSTS`)* |
| Image digest pinning | Gap | F-10 accepted |
| Redis/NATS auth + TLS | Operator | runbook hardening, dev compose unauthenticated |
| Privacy docs, runbook | Done | `docs/privacy/`, `docs/runbook.md` |
| ML model | Not deployed | two trainings, `deployable=false` (section 12) |
| Headed-browser validation (M4) | Not done | machine not released |

## 12. Known limitations
* No headed runs: HTTP/3 from normally launched Edge/Chrome/Firefox and iPhone Safari not captured; browser QUIC profiles are headless captures; forced-QUIC headless Chromium check failed/was not retried; HTTP/3 from real browsers unverified.
* HTTP/3 throughput and the full section 17.6 load matrix (per-core saturation, p50/p99 at 80 %, pprof, challenge/beacon/mixed scenarios) were not measured; `testing/load/` was not created.
* kind smoke deploy not completed; chart never installed on a cluster; CI never run on GitHub; kubeconform default schema fetch hang unexplained (fix-list 5).
* Landing-page beacon: in the headless E2E the beacon script loaded but no `POST /__ab/b/collect` followed; server-side paths (forged cid, wrong Origin, replay) behave as specified. In T-042b `beacon_forgery` detection was 0/5. Needs a quiet-host re-run with a real navigation (fix-list 22).
* Detection (T-042b, M3+M4 profiles, n=5): overall 63.5 % (115/181); `behavior_synthetic` 28.2 % (24/85); stealth headless puppeteer/playwright pass through PoW (0/14, 0/15 vs M2 5/15, 10/15 which came from accumulated flags); L6 `pointer.linear`/`click.centered` never fired (fix-list 26, 27). Human false positives for M3/M4 were not measured (no humans), so the M2 figures are the last human FP measurement.
* Firefox device-key probe needs 110-640 ms against the 50 ms budget (fix-list 25).
* ML model: trained on live labels twice (1025 rows, then 1819), `deployable=false` both times (narrow 12 h window; then no humans in the chronological test split); not activated (fix-list 28). Go evaluator parity passes (max prob delta 2.1e-7).
* Web Bot Auth (T-042b): trusted agents verified 5/5 only after seeding the directory cache, because the hardened directory client refuses private addresses and `AgentHost` rejects `host:port`; harness-side fix only.
* Pooling signal invisible at `AB_POOL_MIN_ORGS=2`; 25 ms collector budget fragile on slow Redis paths.
* k6 runs wrote about 223 k synthetic events into the live demo org (fix-list 29).
* Security: F-3 (session secret), F-4, F-6, F-8, F-10, edge HSTS (section 10).

## 13. M4 fix-list outcomes (`docs/tasks/M4-fixlist.md`)
Done: 2, 3, 4, 7, 10, 11, 13, 14, 17, 18, 20. Closed by T-042c: 8. Measured: 16, 24 (re-run passed). Not measured: 9. Open: 1, 5, 6, 12, 19, 21 (partly re-run), 22, 25-28. Limitations or notes: 15 (accepted), 23, 29. See the file for the status column.

## 14. Recommended next steps
1. Push to GitHub (after approval), watch the first CI run (kubeconform default schemas, `kind-smoke`, `acme-pebble`), fix what it shows; install the chart once on a real cluster.
2. Headed batch when the machine is free: HTTP/3 from Edge/Chrome/Firefox and iPhone Safari, extra QUIC profiles, a humans-only labelled run (feeds the model, L6 thresholds and human FP rate).
3. Decide on fixes 19 (pooling MinOrgs/Score), 25 (Firefox key budget or asynchronous key), 27 (puzzle after PoW when `l3.auto.cdp` fired; contract change).
4. Build the section 17.6 load suite, measure HTTP/3 throughput with and without the capture wrapper, per-core saturation and pprof.
5. Add HSTS to the edge *(fixed in M5 (T-060))* or document it as an operator duty; digest-pin base images in the release workflow; session absolute lifetime.
6. Re-measure the decision log on 10 M rows on a quiet machine; re-run the beacon E2E.

## M5 addendum (2026-12-08)
Written after Milestone 5; the text above is unchanged. Details: `docs/reports/m5-report.md`.
* **Edge HSTS (sections 10, 11, 12): closed.** `AB_EDGE_HSTS` (default `max-age=31536000` in prod, off in dev). The dev edge sends none; it was not observed behind real TLS. See [M5 report section 1](m5-report.md#1-what-was-built-in-m5-architecture-section-18).
* **HTTP/3 throughput (section 8, fix-list 9): measured.** Capture on/off at 8 and 32 connections: 2033 vs 2040 and 2352 vs 2802 req/s; HTTP/2 comparison 1565-1635 req/s. The capture cost at high concurrency (about 16 %) is not settled because of arm order. See [M5 report section 5.1](m5-report.md#51-throughput-ab-t-063b).
* **HTTP/3 from real browsers (sections 3, 12, fix-list 12): partly.** No Alt-Svc upgrade in Edge, Chrome or Firefox with the dev CA; forced QUIC to `127.0.0.1` works in Edge and Chrome (8/8). The QUIC profile is still not stored in the event; Safari and mobile are still missing. See [M5 report section 5.2](m5-report.md#52-real-browsers-t-064a).
* **Human false positives not measured (section 12): closed in part.** 4/316 (1.3 %), 0 on residential. Pointer input and puzzle completion unmeasured. See [M5 report section 4](m5-report.md#4-humans).
* **Stealth headless via PoW and L6 never firing (section 12): changed.** See [M5 report section 3](m5-report.md#3-bots-that-get-through-before-and-after). `beacon_forgery` stays 0/5.
* **ML model not deployed (sections 11, 12): not closed.** Retrained, still `deployable=false`. See [M5 report section 6](m5-report.md#6-model).
* **Helm on kind, CI (sections 7, 12): not closed.** Still not run; actionlint and shellcheck also not run. See [M5 report section 7](m5-report.md#7-deployment-and-ci).
