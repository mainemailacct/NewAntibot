# ANTIBOT Milestone 1 report (T-015)

Date 2026-11-26, branch `milestone-1`. Machine: Windows 11, Intel i7-1185G7 (4C/8T, 3.0 GHz), 16 GB RAM, Docker Desktop (8 GB VM), otherwise idle. Edge/API/ingest/dashboard run as compose project `antibot` on the standard ports (8443, 8088, 9100, 4000, 3000); infra (postgres, redis, nats, clickhouse) shared.

## 1. What was built
* **Edge (Go)**: raw-ClientHello TLS transport (h1/h2), link/domain resolution from Redis with in-memory cache, decision engine in-process with L1 (IP/ASN/proxy/TLS) and L2 (UA, headers, client hints, H2 fingerprint) collectors, log-odds scorer, balanced/strict/permissive policy, invisible JS challenge, decoy/tarpit, per-org whitelist, verified crawler handling, NATS event publishing.
* **API + ingest (TS)**: links, domains, whitelist, abuse, analytics, SSE stream, publisher to Redis; ingest worker batches decision events into ClickHouse.
* **Dashboard (Next.js)**: overview, links, link detail with decision log and "Why?", live feed, whitelist, domains, abuse.
* **Harness**: bot/human matrix (36 profiles x 6 scenarios), mock edge, manual mode, E2E demo script, k6 script.

## 2. E2E evidence (`docs/reports/m1/`)
Script: `testing/harness/src/scripts/e2e-demo.mjs` (needs `AB_SEED_PASSWORD`). Created link `e2e-...` as the demo user via the API (balanced, invisible challenge), then:
* host Microsoft Edge, normal launch, temp profile, closed afterwards: reached the real destination (ALLOW, risk 3.0, `l1.tls.browser_match`);
* `curl`: 302 to decoy (DECEIVE, risk 98.1, `automation_tool`); Playwright headless Chromium: decoy (DECEIVE, risk 62.8, `headless`);
* ClickHouse holds exactly these 3 decisions for the link; dashboard Clicks 1,970 -> 1,973 (human 1,609 -> 1,610, bots 321 -> 323);
* live feed (SSE through the dashboard route handler against the **real** API, fix-list item 19) showed the 3 events within seconds; "Why?" lists signals and layer totals.
Files: `01-overview-before.png`, `02-overview-live-feed.png`, `02b-overview-counts-after.png`, `03-link-decision-why.png`, `e2e-result.json`.

## 3. Bot-vs-human matrix (real edge, n=5 per bot profile x scenario)
Raw files: `matrix-full/` (all 36 profiles, n=5, humans n=2, whitelist), `matrix-humans/` (human profiles n=5), `matrix-browser-ip/` (real browser fingerprint with residential/mobile/datacenter test IPs). Definitions are in `testing/harness/README.md`.

| Measure | Result |
|---|---|
| Human FP rate (decoy/tarpit/403/interactive challenge), real browsers launched normally (Edge + Chrome, 6 scenarios) | **0.0% (0/60)**, upper 95% bound ~5% |
| Human FP, all human profiles incl. scripted headed Chromium/Firefox and real-browser fingerprints on residential/mobile IPs | **0.0% (0/240)** (target < 1%: met, the 95% bound is ~1.2%) |
| Datacenter IP (5 clouds, header-only clients) | 100% (150/150) |
| HTTP tools (curl, wget; host + container) | 100% (90/90) |
| HTTP libraries default UA (requests, node fetch, axios) and spoofed-UA libraries (requests, httpx h2, Go, node) | 100% (90/90 and 120/120) |
| Spoofed Googlebot UA from AWS IP | 100% (30/30) |
| Tor exit IPs | 100% (30/30) |
| Headless browsers (puppeteer shell, Playwright Chromium: 60/60; Playwright Firefox headless: 0/30) | 66.7% (60/90) |
| Stealth-lite headless (UA + sec-ch-ua overridden) | 0% (0/30) |
| Real browser (headed Chromium) from datacenter IP | strict 100% decoy, balanced: challenged and **passed** 5/5, balanced/permissive "none" challenge and permissive: allowed |
| Invisible challenge pass rate (real browser, balanced, datacenter IP) | 100% (5/5) |
| Verified Googlebot (ip-googlebot-verified) reaches destination | 100% (30/30) |
| Whitelist propagation (per-org key + version + pub/sub) | 0.5 s (limit 30 s) |

Header-only residential/mobile probes (Node fetch with Chrome headers) are classified as bots (100%) because of their library TLS/H2 fingerprint; they are not humans and are excluded from the FP rate. The same IPs with a real browser are never flagged (0/60, signals `l1.asn.residential`/`l1.asn.mobile` only). `stealth-lite` and Firefox headless cannot be separated from real browsers by L1/L2 (identical TLS, headers and H2 settings); that is the job of the JS sensor (M2).

## 4. Calibration
**No weight or threshold changes.** Reasons: 0 human false positives in 240 trials; every miss class (stealth-lite, headless Firefox, real browser on datacenter IP under permissive/none) is a "looks exactly like a browser at L1/L2" class that cannot be fixed by re-weighting without creating human FPs, and tuning on those samples would be overfitting. Before = after. ASN seed cross-check (fix 3): `go run ./decision/ipintel/cmd/asncheck` flags 0 of 228 seeded ASNs.

## 5. Performance (quiet machine)
| Item | Target | Measured |
|---|---|---|
| `BenchmarkDecide` (engine) | < 50 us | 29.5 / 30.1 / 35.7 us (6.9 KB, 53 allocs) |
| ipintel `Lookup` | < 2 us | 0.75-0.79 us (city lookup 1.0-1.1 us) |
| Enrich cache hit | < 10 us | 1.3-1.6 us |
| l1proxy p99 vs Redis PING p99 | < 3 ms over baseline | PING p99 1.04 / 1.35 / 0.81 ms; collector p99 1.36 / 1.44 / 1.38 ms (over baseline +0.32 / +0.09 / +0.57 ms) |
| Transport vs stdlib overhead | < 5% | h1 seq 127.9 vs 131.0 us (-2%), h1 par 25.9 vs 25.9 (0%), h2 seq 142.8 vs 149.5 (-4%), h2 par 35.1 vs 36.5 (-4%) (medians of 3, 3 s each) |
| Handler allow path (`BenchmarkHandlerAllow`) | n/a | 5.9-6.6 us |
| k6 (64 VUs, 90 s, mixed Chrome/Safari/curl/python/Googlebot headers, k6 and edge on the same host, via Docker NAT): decision latency p50 | < 100 ms | **< 2.5 ms** (histogram bucket; 33% < 0.5 ms) |
| same, decision p99 | < 250 ms | **< 100 ms** (98.0% < 50 ms, 99.9% < 100 ms); mean 6.1 ms |
| same, k6 `http_req_duration` | n/a | p50 46 ms, p90 103 ms, p99 190 ms, max 439 ms (includes client-side queueing at 64 concurrent VUs on the shared host) |
| throughput | n/a | 1,100 req/s sustained, 99,072 requests, 0% errors |

The engine already meets its target, so no profiling/optimisation was needed. Evidence: `k6-summary.txt`, `edge-metrics-before/after.txt`; script `testing/harness/perf/k6-edge.js` (sends `Host: localhost`, because `host.docker.internal` is not a default host).

## 6. Bugs found and fixed
* `TestCustomDomain` flake (fix-list T-015 req. 0): **test assumption, not a production bug.** The test stored the domain key directly in Redis without the `domain.upsert` event; the first (unverified) request had cached a negative entry for `NegTTL`, which the test env sets to 1 ms, so the verified-domain request raced the expiry (about 1 in 5). In production the API sets the key and then publishes `domain.upsert`, which purges the host (`Store.Invalidate`); without the event the worst case is a 404 for `NegTTL` (2 s), bounded. The test now sends the event; `-count=50` passes.
* `docker-compose.yml`: `ingest` command override replaced by the entrypoint command `ingest` (API entrypoint fixed earlier); edge cert path now `${AB_EDGE_CERT:-edge}` (LAN cert).
* Harness: added `--outcome-host/--outcome-public-host`; `human-manual` now covers strict/balanced/permissive in parallel with a 20 min wait; new profiles with real-browser fingerprint on residential/mobile/datacenter test IPs (exercises the challenge path); fixed `runPlaywrightHuman` not sending the test-IP header.
* `scripts/dev-certs.sh --lan <ip>` (LAN certificate), `scripts/apple-check.sh`.
* Fix-list status: 2 and 9 closed (table above), 3 closed (asncheck), 4 closed (`go test -race -count=5 ./edge/...` green; the 10x run was not repeated), 19 verified closed (iOS/macOS labels, em dash for missing category, whitelisted sub-label under Clicks, SSE against the real API), 20 closed (matrix with per-org whitelist and human profiles re-run; chrome-headless-shell zip stall reproduced, tar workaround works), 5 verified (challenge verify resolved via `ab:linkid` in the balanced challenge runs), 11 prepared, pending the real device.
* Note: the first `bootstrap.sh` recreated the infra `clickhouse` container (compose config drift) and generated a fresh `.env`; the old demo user password hash no longer matched, so it was reset directly in Postgres (demo password = `AB_SEED_PASSWORD` in `.env`).

## 7. Known limitations
* No JS sensor yet: stealth headless, headless Firefox and real browsers on datacenter IPs pass L1/L2 (see table); the invisible challenge is a token interstitial a real browser passes trivially.
* Safari/iOS profiles are rule-derived and unverified until the Apple check (`apple-check.md`); no .NET/okhttp captures.
* TCP SYN fingerprinting is disabled on Docker Desktop (`AB_TCP_FP_ENABLED=0`).
* Behind Docker Desktop NAT all LAN clients appear with the same source IP; IP-reputation signals are only meaningful with the `X-AB-Test-Client-IP` hook (dev only, `AB_DEV_TRUST_TEST_HEADERS`).
* Matrix human sample sizes are small (60 normally launched); the FP bound is statistical, not a production figure.
* Fix list still open: 17 (platform admin role, M2), 18 (verified: `npm test` green below), 11 (real device).

## 8. Recommended M2 priorities
1. JS sensor + behavioural token (closes stealth headless / real-browser-on-DC-IP).
2. Apple-device captures into the TLS/H2 profile DB; Android/Firefox profile captures.
3. Device-history / cross-request signals and rate-based IP state; per-org tuning UI.
4. Platform admin role and abuse triage; privacy (data deletion) end-to-end.
5. Linux deployment with TCP fingerprinting; production load test on real hardware and CI-run matrix.
