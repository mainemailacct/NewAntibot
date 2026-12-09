# ANTIBOT Milestone 2 report (T-027c)

Date 2026-11-28, branch `milestone-2`. Machine: Windows 11, Intel i7-1185G7 (4C/8T), 16 GB RAM, Docker Desktop (8 GB VM). The stack (compose project `antibot`) runs on the standard ports. Browsers: Microsoft Edge 157 and Chrome 157 (normal launch, temporary profiles, SPKI-pinned dev certificate, closed afterwards), Playwright Chromium/Firefox/WebKit (headless).

**Status.** All headed-browser work was completed on 2026-11-29 after the user released the "no visible window" restriction (first pass on 2026-11-28 was stopped on request). Nothing is pending except the Apple-device check.

## 1. What was built in M2
* **JS sensor** (`sensor/`): encrypted payload (AES-256-GCM, single-use ticket), ~25 probes (L3 automation/headless/tamper, L4 canvas/WebGL/audio/fonts/hardware, L5 consistency), 350 ms hard cap, optional WebRTC through the edge's own STUN, JS-disabled fallback (`/__ab/s/nojs`). Probe list and privacy disclosure: `sensor/PROBES.md`.
* **Two-phase edge** (Go): request phase (L1/L2) then sensor phase (`/__ab/s/collect`) re-scoring phase-1 + sensor signals; clearance cookie v2 skips the sensor on the second click; adaptive sensor for permissive links; L3/L4/L5 collectors, device history (`devhist`), STUN responder.
* **API platform**: API keys (scoped, rate-limited, audit-logged), TOTP two-step login with recovery codes, members/invites, platform admin, analytics with phases (`unresolved`, `sensorChecked`), signal statistics, decision labels (`manual`, `harness`).
* **Dashboard**: Signals page, two-phase "Why?" view, Unresolved / Sensor-checked KPIs, API keys, Security (TOTP), Members, label control.
* **Harness**: M2 profiles (Selenium, stealth frameworks, anti-detect, spoofing, curl_cffi, sensor forgery/replay, real-browser humans with privacy variants), two-phase attribution, per-layer table, labels script.

## 2. Stack upgrade (requirement 1)
`bash scripts/bootstrap.sh --with-demo-traffic` rebuilt all images (edge now ships the real sensor bundle; the Dockerfile sensor stage fails the build when the sensor build fails), then **stopped with exit 1**: `docker compose up -d` wanted to recreate postgres/redis/nats/clickhouse (config drift: the M1 infra containers carry the old `antibot-redis` names, compose now names them `antibot-redis-1`) and failed on a name conflict. No data was touched: I removed the four never-started replacement containers, left the original infra containers (and all volumes) in place, started `api ingest edge dashboard` with `docker compose up -d --no-deps` (images from the bootstrap build) and ran the seed (`docker-entrypoint.sh seed`) by hand. The demo-traffic seed was *not* repeated (7 days of demo data already present). **Bootstrap robustness follow-up**: when only the infra config drifted, `bootstrap.sh` should `up -d --no-recreate` infra; recorded as a recommendation (a pure M1->M2 upgrade of an existing stack aborts today).

| Check | Result |
|---|---|
| `antibot.decision_events` rows | before **246,229** (18:36, verified before the upgrade), immediately after the upgrade **246,229**; later growth is only the matrix/E2E traffic (474,178 at 21:50). M1 data preserved. |
| Services | api, ingest, dashboard, edge (recreated 18:42-18:46), postgres, redis, nats, clickhouse all `healthy` |
| Postgres migration | `api_keys`, `totp_recovery_codes`, `org_invites`, `audit_log`, `users.platform_role/totp_*` present; platform admin `admin@antibot.local` (role `admin`) created by the seed |
| ClickHouse migration 004 | `decision_events.phase/request_id/device_hash/sensor_ms/sensor_build` present, `decision_labels` created and used (541 harness labels, 1 manual) |
| Edge serves the real sensor | sensor page with `ab-boot` block, script `/__ab/s/<build>.js`; 25,000+ collects in the load test |
| STUN | `3478/udp` published on the edge container |
| Dev hooks | `.env` has `AB_DEV_*=0`; for the matrix the edge was recreated with `AB_DEV_TRUST_TEST_HEADERS=1 AB_DEV_DEBUG=1` from the shell (not written to `.env`), see section 10 |

## 3. E2E demo (`docs/reports/m2/`, `e2e-result.json`, screenshots 01-12)
Script `testing/harness/src/scripts/e2e-demo-m2.mjs`. **Run in the window-free variant (`E2E_NO_EDGE=1`)** because of the "no visible browser" instruction:
* API key created **in the dashboard** (screenshots 02, 02b), then a balanced two-phase link created **with that key** (201, `protection.sensor: auto`); the same key gets 403 on `/api-keys` (keys never manage keys).
* curl: phase-1 DECEIVE (`l2.ua.automation_tool`, `l1.tls.automation_lib`, risk 98.1), redirect to the decoy; Playwright headless Chromium: phase-1 DECEIVE (HeadlessChrome UA, risk 62.5).
* **Two-phase flow with headless WebKit** (residential test IP): request phase `ALLOW outcome=sensor` (risk 30.6), sensor phase `DECEIVE`, risk **99.9**, `l3.auto.webdriver`, `l3.auto.cdp`, `l4.device.bad_history`, sensor 374 ms, device hash present. ClickHouse holds both rows with the same `request_id` (`phase=request` / `phase=sensor`, `event_type=challenge_fail`). Screenshot 05 is the two-phase "Why?" (request phase block, sensor phase block with sensor time, device hash, sensor build, layer totals).
* Signals page (07) and Overview with Unresolved / Sensor-checked KPIs (03); the live feed stayed empty in this run (SSE items are only shown for events arriving while the page is open; the events were created before the overview was opened), the decision log (04) shows the rows.
* TOTP: enabled in the UI for the demo user (08, 10 recovery codes), new session logged in with the code (09, 10), then turned off again so the demo login stays a plain password login. Member invited (11, 12: pending). One decision labelled (06: "Labelled as Bot", follows the row's verdict).
* **Normally launched Edge (run on 2026-11-29, `docs/reports/m2/e2e-edge/`, `e2e-result.json` + screenshots)**: first click: request phase `ALLOW outcome=sensor` (risk 3.0), sensor phase `ALLOW` to the destination (risk 3.0, sensor 359 ms, `challenge_pass` event), 1.7 s from launching a cold Edge to the destination hit; **second click in the same profile: 4 ms, `ALLOW destination` with `l7.token.clearance`, no sensor page**; JS-disabled Edge (pref + blink flag) reaches the destination through `/__ab/s/nojs` (`l3.sensor.no_js`). The dashboard steps (API key, link via key, two-phase Why?, Signals, KPIs, TOTP, invite, label) were repeated in the same run.

## 4. Bot-vs-human matrix (real edge, n = 5)
Definitions are in `testing/harness/README.md`. Runs (raw files in `docs/reports/m2/`):
* `matrix-humans/` - first human run: Edge/Chrome/Firefox variants x strict/balanced/permissive, n=5 (585 cases).
* `matrix-humans-after-fix/` - Edge/Chrome variants x strict/balanced after the sensor fix of section 6 (340 cases).
* `matrix-bots/` - first full bot run: 44 profiles x 3 modes + balanced sensor off, n=5 (820 cases).
* `matrix-nowindow/` - final window-free bot run after the fix (29 profiles incl. curl_cffi, sensor forge/replay and all headless frameworks, 4 scenarios, n=5, 560 cases) with whitelist propagation and ground-truth labels.

### 4.1 Human false positives (the target is < 1 % of real browsers)
After the fix, Edge + Chrome, normally launched, temporary profiles, SPKI pin, strict **and** balanced (mode `permissive` was run before the fix: 0 FP):

| Class | n | FP | Remarks |
|---|---|---|---|
| Normally launched (default, de-CH, dark, small window; residential, mobile and **datacenter** IPs, direct) | 195 | **0 (0 %)** | highest risk 7.4 (residential/mobile), datacenter 74.6 (balanced Challenge, fails open) |
| Privacy (InPrivate/Incognito, tracking prevention) | 77 | **0 (0 %)** | |
| JavaScript disabled, residential / mobile IP | 39 | **0 (0 %)** | `l3.sensor.no_js` + half-score `l2.ch.inconsistent` |
| JavaScript disabled, **datacenter** IP | 20 | **20 (100 %)** | expected and documented: VPN/cloud user without JS is indistinguishable from a no-JS scraper; decoyed on balanced and strict |
| **All real browsers** | 331 | **6.0 % (20/331)**, **0.0 % (0/272)** without the JS-disabled-on-datacenter class | |

Before the fix the same classes were 6.5 % (normal, driven entirely by datacenter-IP humans) / 14.7 % (privacy) and `mobile` JS-disabled 31 % on strict. Three artefacts explain every number and none is hidden:
1. **Sensor stall (a real bug, fixed, section 6)**: a cold first `RTCPeerConnection` (STUN is only sent when phase-1 risk >= Challenge, i.e. for VPN/datacenter visitors) blocks the main thread for 0.4-2.9 s; the 350 ms deadline then fired before the L3 probes ran and the payload arrived with 6 of 6 L3 probes missing (`l3.sensor.incomplete`), which together with datacenter points decoyed 5/5 datacenter humans on balanced. It also let `playwright-chromium-headed` (webdriver = true) through 3 of 5 times.
2. **Stale IP flags**: the first human run followed the bot run on the same 2-3 test mobile/residential addresses, so `l1.ip.flagged` (24 h shared flag, conf 0.5) was inherited by the human mobile IPs (31 % JS-disabled FP on strict). All later runs clear `ab:ip:flag*` before starting; this is the CGNAT risk of fix-list T-027a finding "shared-IP flagging", still real for production.
3. **`l4.device.many_ips`** (harness artefact explained in the brief): now that device hashes are complete, the simulated IPs of one physical machine fire it (0.96-1.6 points) in 6 of 331 runs (1.8 %); none reached a decision change. Humans were *not* run with it disabled; a real human uses few IPs.
* **Firefox 159 over plain HTTP** (the dev certificate cannot be pinned in Firefox; `matrix-firefox-http/`, default + RFP x residential/mobile/datacenter, strict/balanced/permissive, n=5, 72 valid cases): **residential/mobile 0/57 FP (0 %), including RFP (0/29), highest risk 12**. The only false positives are datacenter-IP Firefox on **strict** (5/5, risk 71): they carry +1.0 `l1.tls.plaintext` which exists only because this run used HTTP (a harness transport artefact); with HTTPS the same class sits at the Edge/Chrome level (risk ~35, passes). Balanced and permissive datacenter Firefox reached the destination 10/10.
* Brave not installed; Selenium/undetected-chromedriver not installed (skipped, not failed).

### 4.2 Detection per category (`matrix-nowindow`, final fix, n=5; excludes headed profiles, see 4.4)
| Mode | Bots detected | Phase 1 L1/L2 | Sensor phase | Unresolved |
|---|---|---|---|---|
| strict | **135/135 (100 %)** | 105 | 25 (L3 15, L4 5, L2 5) | 5 |
| balanced | **130/135 (96.3 %)** | 105 | 20 (L3 15, L4 5) | 5 |
| permissive (adaptive sensor) | 105/135 (77.8 %) | 95 | 10 | 0 |
| balanced, sensor off (= M1 flow) | 105/132 (79.5 %) | 105 | 0 | 0 |

| Category | n | detected (all modes) |
|---|---|---|
| http tools / http libraries / spoofed-UA libraries / datacenter IPs / Tor / spoofed Googlebot | 60 / 60 / 80 / 100 / 20 / 20 | 100 % |
| sensor forgery (`sensor-forge`, `sensor-replay`, now through curl_cffi) | 40 | **100 %** (all caught at phase 1: the Go/TLS stack and header order; the ticket/AAD path is covered by Go tests and the browser flows) |
| headless browsers (Playwright Chromium/Firefox/WebKit, Puppeteer shell) | 78 | 76.9 % (strict/balanced 100 %, permissive 0 % for Firefox/WebKit) |
| stealth headless (UA + client hints overridden) | 20 | 50 % (strict/balanced 100 %, permissive/off 0 %) |
| stealth frameworks, headless (puppeteer-extra, playwright-extra) | 39 | 38.5 % (strict 100 %, balanced 50 %: puppeteer-stealth 0/5 at risk 73, permissive 0 %) |
| TLS impersonation (curl_cffi chrome, never runs JS) | 20 | 50 % (strict/balanced: stuck at the sensor page = **unresolved**, permissive/off: reaches the destination) |

**Human-like-by-design caveat of permissive.** `permissive` is adaptive: the sensor page is only served when phase 1 says CHALLENGE, so a clean-looking client (curl_cffi, stealth-lite) never reaches the sensor. That is the designed trade-off (guardrail: never add friction in permissive), not a regression.

**Caught by layer** (strict + balanced, sensor profiles; phase = the phase whose score decided): phase-1 L1 110, phase-1 L2 100, **sensor L3 30**, sensor L4 10, sensor L2 5, unresolved 10. The sensor layer is what catches Playwright Firefox headless (`l3.auto.webdriver`), WebKit (`webdriver`, `l5.platform.impossible`, `l2.h2.fingerprint_mismatch`), stealth-lite (`l3.auto.cdp` + `webdriver`), and puppeteer/playwright stealth headless (`l3.auto.cdp`, `l3.tamper.native`, `l4.device.bad_history`). Unresolved = curl_cffi (never completes the sensor).

### 4.3 Other measures
* Invisible-challenge pass rate (CHALLENGE ended at the destination, matrix-nowindow, all bots that were challenged and solved it): 4/4 (100 %); humans: no CHALLENGE outcome was observed (all reached the destination directly).
* Verified agents (Googlebot ranges) reach the real destination: **20/20 (100 %)** in every run (never a sensor page: anti-cloaking guarantee).
* Whitelist propagation (per-org key + version + pub/sub): **0.5 s** (limit 30 s).
* **Unresolved rate** (stuck at the sensor page, never completed): humans 0 of 331; bots: curl_cffi (expected). Dashboard KPI "Unresolved" counts request-phase sensor pages without a sensor event after 60 s (the large number in the demo org comes from the 7-day demo seed and the harness).
* **Sensor round trip** (page response -> destination, cold temporary Edge/Chrome profiles, includes browser/GPU process warm-up): humans after the fix n=272, **p50 638 ms, p95 1,566 ms**; first human run n=235 p50 639 / p95 823 ms. Target p50 < 500 ms: **not met on cold profiles** (warm browser, 2026-11-29 quiet run: Edge p50 470 ms, section 5). Sensor `dur` (browser, humans): p50 453 ms, p90 628, p95 1,123, p99 1,804 (ClickHouse `sensor_ms`, n=321); the cap of 350 ms is exceeded because synchronous probes and a stalled thread cannot be interrupted.
* **Device hash completeness**: only **7.2 %** (23 of 321) of human sensor payloads carry a device hash (needs `canvas.h`, `webgl.renderer`, `fonts.h`) within the budget on this host. `l4.device.*` history signals are therefore mostly dormant in this setup; no FP effect. See section 6 (fix 8).
* **Ground-truth labels**: 541 + 423 + 72 labels (`source = harness`: bots and humans) posted through an API key with scope `labels:harness` (`testing/harness/src/scripts/post-labels.mjs`; those runs used `AB_HARNESS_ORG_ID` = the demo org so the API org check passes). Runs made before that option (`matrix-humans*/`, `matrix-bots/`) used random organisations and are not labelled.

### 4.4 Headed bot profiles after the sensor fix (`matrix-bots-after-fix/`, 24 profiles x 4 modes x n=5, 420 cases, visible windows)
Detected / valid runs per mode (strict, balanced, permissive, balanced sensor off):

| Profile | strict | balanced | permissive | off |
|---|---|---|---|---|
| scripted Playwright humans (headed Chromium/Firefox, residential/mobile IP) | 5/5 (x4) | 5/5 (4/4 Firefox) | 0/5 | 0/5 |
| `playwright-chromium-headed` (webdriver) | 5/5 | **5/5** (was 2/5) | 0/5 | 0/5 |
| `browser-datacenter-ip` (real browser, datacenter IP) | 5/5 | 5/5 | 0/5 | 0/5 |
| `playwright-stealth-headless` / `puppeteer-stealth-headless` | 5/5, 5/5 | 3/5, 0/5 | 0/5 | 0/5 |
| **`playwright-stealth-headed` / `puppeteer-stealth-headed`** | **0/4, 0/5** | **0/5, 0/4** | 0/5 | 0/5 |
| **`antidetect-noise`** | 1/5 | 0/5 | 0/5 | 0/4 |
| `ua-spoof-iphone-on-desktop`, `tz-lang-spoof`, `sensor-forge`, `sensor-replay` | 100 % | 100 % | 100 % | 100 % (phase 1) |
| `playwright-chromium-stealth-lite`, `playwright-firefox-headless`, `playwright-webkit-headless`, `curl-impersonate` | 5/5 | 5/5 | 0/5 | 0/5 |
| `puppeteer/playwright-chromium-headless` | 5/5 | 5/5 | 5/5 | 5/5 |

Headed stealth frameworks and the anti-detect browser **still pass**: only `l3.auto.cdp` (1.4) and, for anti-detect, `l3.tamper.native` (0.96) fire (risk 17-35 < Challenge, which fails open in M2). See section 6. Selenium and undetected-chromedriver are not installed (skipped).

**Consolidated detection (all bots; headed rerun for the 24 profiles, window-free run for the remaining 5 tool/library/IP profiles; n=5 each; `human_scripted` Playwright humans counted as automation):**

| Mode | Detected | Excluding headed stealth + anti-detect |
|---|---|---|
| strict | **93.1 % (176/189)** | 100 % (166/166) |
| balanced | **88.8 % (167/188)** | 98.8 % (164/166 valid) |
| permissive (adaptive sensor) | 60.3 % (114/189) | - |
| balanced, sensor off (M1 flow) | 61.2 % (115/188) | - |

Caught by layer (detected bots, strict/balanced): phase-1 L1 60 + L2 55 each, **sensor L3 46 / 44**, sensor L2 8 / 0, sensor L4 2 / 3, unresolved 5 / 5 (curl_cffi). In permissive the sensor only runs for ambiguous visitors (10 phase-2 catches of 114).

### 4.5 Comparison with M1 (same harness, edge M1 vs M2)
| Class | M1 (`m1-report.md`) | M2 (strict / balanced) |
|---|---|---|
| Headless browsers (Puppeteer shell, Playwright Chromium, Playwright Firefox) | 66.7 % (60/90); Firefox headless 0 % | Chromium/Puppeteer 100 % (phase 1), **Firefox headless 100 %** (sensor), WebKit 100 % |
| Stealth-lite headless (UA + client hints overridden) | 0 % | **100 %** (sensor `webdriver` + `cdp`) |
| Sensor forgery / replay | not applicable | 100 % |
| TLS-impersonating client without JS (curl_cffi) | not tested | caught as *unresolved* (never completes the sensor) in strict/balanced |
| Stealth frameworks (puppeteer-extra, playwright-extra), headless | not tested | strict 100 %, balanced 50 % |
| Stealth frameworks, **headed**; anti-detect browser | not tested | **0 % (rerun after the fix: 0/9 strict, 0/9 balanced; anti-detect 1/5, 0/5)**: newly *measured* gap, see sections 6-7 |
| Human FP, normally launched real browsers | 0 % (0/60) | 0 % (0/272, 3 IP classes + privacy) |

## 5. Performance (quiet machine)
Conditions: before the measurements the harness was stopped; CPU 8-16 % (`Get-Counter`), top consumers other than this project: Chrome (user, several processes), explorer, Telegram, VS Code, Edge (user), com.docker.backend. The first reading of the day (19-31 % with the user's applications open) was not used. Nothing of other users was stopped.

| Item | Target | Measured |
|---|---|---|
| `BenchmarkDecide` (request phase) | < 50 us | **30.1 / 31.5 / 32.8 us** (6.9 KB, 53 allocs) |
| `BenchmarkDecideSensorPhase` | < 80 us | **23.6 / 23.9 / 24.2 us** (9.7 KB, 47 allocs) |
| `/__ab/s/collect` p99, real Redis + real engine (one-segment client) | < 50 ms | **<= 5 ms** (1 connection, mean 1.4 ms), **<= 10 ms** (4 connections, mean 2.3 ms), 3,000 collects, 0 errors |
| k6 sensor phase (32 VUs, 60 s, 10 % invalid + 10 % replayed envelopes, Docker NAT, k6 on the same host) | n/a | 883 req/s (421 full iterations/s), **0 % errors**; `ab_edge_decision_seconds` p50 <= 0.5 ms, p99 <= 25 ms; `ab_sensor_collect_seconds` mean 25.6 ms, p99 <= 100 ms (queueing at saturation + k6's 40 ms Nagle step on ~10 % of POSTs, see below); at 4 VUs: collect mean 7.0 ms, p99 <= 50 ms |
| k6 request phase (64 VUs, 60 s, mixed headers) | M1: 1,100 req/s | **1,822 req/s**, 0 % errors, `ab_edge_decision_seconds` mean 3.2 ms, p50 <= 1 ms, p99 <= 50 ms (M1: p99 < 100 ms); k6 `http_req_duration` p50 26.5 ms, p99 121 ms |
| Page -> redirect p50, normally launched Edge (n=20 cold + 20 warm, quiet host, SPKI pin; Chrome in brackets) | < 500 ms | cold **592 ms** (p95 1,025) [574 / 1,374], warm **470 ms** (p95 575) [490 / 716]: **warm meets the NFR, cold does not** (cold includes browser/GPU process start); harness humans n=272 (cold profiles): p50 638 / p95 1,566 |
| Sensor `dur` (humans, n=321) | <= 350 ms cap | p50 453, p90 628, p99 1,804 ms |
| WebRTC gathering with the edge STUN (Edge, 5 launches) | n/a | warm `RTCPeerConnection`: host candidate 3-5 ms, **srflx 6-8 ms** (38 ms max); a **cold first** one: constructor 457-471 ms in 3 launches, **1.8 s and 2.3 s** in 2 (it blocks the page); the srflx follows within 10-60 ms of the constructor |

Fix 2 analysis: the k6 p99 of 100 ms at 32 VUs looked like a miss. The histogram is bimodal (p50 2.5 ms, p90 ~47 ms at *every* load from 4 to 32 VUs). Cause: k6's Go client writes request headers and body in separate TCP segments; Nagle plus delayed ACK adds ~40 ms to ~10 % of POSTs and the edge's handler timer includes the body read. A client that writes headers and body in one segment (`testing/harness/perf/collect-latency.ts`) gets p99 4.8 ms client-side and <= 5-10 ms in `ab_sensor_collect_seconds`, so no profiling or code change was needed. Raw output: `docs/reports/m2/perf/`.

## 6. Calibration
**No weight or threshold change.** Before = after for every signal Def (`contracts/signal-catalog.json` unchanged).
* **Human FP**: the only human false positives were caused by the sensor stall bug (fixed, below) and stale shared-IP flags (harness order); both are *wrong behaviour*, not wrong weights, so they were fixed/removed instead of re-weighted. The remaining class (JS disabled on a datacenter IP) is by design.
* **Fix made (sensor)**: `Probe.critical` - `webdriver`, `autoGlobals`, `cdp`, `nativeTamper` start first, back to back, before any yield (`sensor/src/collect.ts`, `sensor/src/probes/l3.ts`; unit test "runs critical probes first even when an earlier-listed probe blocks the thread past the deadline"). Before/after (same profile sets): datacenter-IP Edge/Chrome humans on balanced 0/10 -> 10/10 reached the destination; `l3.sensor.incomplete` on humans 20 -> 0; `playwright-chromium-headed` (webdriver) was detected only 2/5 on balanced before the fix (the other 3 had `l3.sensor.incomplete`); its post-fix rerun is **5/5 on balanced and strict** (section 4.4). 0 `l3.sensor.incomplete` on humans (331 runs) after the fix.
* **Stealth frameworks passing balanced (puppeteer-stealth-headless 0/5, risk 73; headed stealth and anti-detect 0/5, risk 17-35)**: `l3.auto.cdp` fires on these and on **0 of 827 real-browser runs** (496 + 331). The class is real and M2 *should* catch it, but the arithmetic shows why re-weighting does not help: risk is `sigmoid(sum - 3)`; a lone `l3.auto.cdp` (1.4) plus a flagged IP is risk 17, balanced Bot starts at 80 (sum 4.4) and a sensor-phase CHALLENGE fails open in M2. Getting these bots to DECEIVE would need `l3.auto.cdp` ~4+ points, i.e. a veto on a signal that also fires for a user with DevTools open and that was measured on one framework family. Not done; the gap is measured and left for M3 (PoW/behaviour escalation of the 30-80 risk band). Human headroom for an M3 sensor-phase threshold: real humans on residential/mobile peak at risk 7.4 (p95 3.0, n=232) while the stealth/anti-detect bots sit at 17-73.
* **Fix 8 - sensor budget (250 vs 350 vs 600 ms): keep 350 ms**, decision with data (normally launched Edge 157, balanced link, n=20 cold + 20 warm per cap, quiet host, one process tree per launch; `docs/reports/m2/perf/timing-edge-cap*.summary.txt`):

| Cap | cold page->redirect p50 / p95 | cold device hash missing | warm p50 / p95 | warm hash missing | sensor `dur` p50 cold / warm |
|---|---|---|---|---|---|
| 250 ms | 452 / 1,228 ms | 17/20 | 369 / 954 ms | 3/20 | 340 / 266 ms |
| **350 ms (shipped)** | 592 / 1,025 ms | 19/20 | 470 / 575 ms | 0/20 | 447 / 350 ms |
| 600 ms | 769 / 1,441 ms | **2/20** | 351 / 827 ms | 0/20 | 611 / 235 ms |

  The warm numbers are within run-to-run noise of each other (the sensor ends when its essential probes are in); only the **cold** visit changes: 600 ms makes the cold device hash complete (90 % vs 5 %) at **+180 ms** cold p50, 350 ms keeps cold p50 near 600 ms and warm under 500 ms, 250 ms gives up the hash even when warm in 15 % of cases. The hash is only useful for repeat visits (device history), the first visit of a cold browser has no history to match, and the 500 ms NFR is already missed cold; so the cost of 600 ms is paid on exactly the visits that gain least. Kept 350 ms; the real fix is to take WebGL/canvas (cold: webgl 274 ms) off the critical path (M3 item 3).
* **Fix 12 - low-entropy device trust**: keep the T-027a rule (no `l4.device.good_history` for iOS/macOS/Safari hashes or hashes seen from > 3 networks in 24 h). No Safari device was available, so the matrix cannot calibrate it; Apple check pending.
* ASN seed cross-check unchanged (0 of 228 flagged).

## 7. Known limitations
* **Headed stealth automation and anti-detect browsers pass strict/balanced** (section 4.4, 6); sensor-phase CHALLENGE fails open until M3 adds PoW/behaviour. `curl_cffi`-class clients are caught only as "unresolved".
* Behaviour (L6) and PoW are M3. Permissive mode serves the sensor only to ambiguous visitors, so clean-looking bots pass permissive by design.
* Safari/iOS unverified (Apple check pending); Playwright WebKit shows `l5.platform.impossible` / `l2.h2.fingerprint_mismatch` artefacts (fix 10 open).
* Docker Desktop NAT: TCP fingerprint and RTT collectors are off; all LAN clients share one source IP; IP-sensitive tests use the dev header/cookie hooks.
* Device hash completeness 7 % on this host within 350 ms (section 4.3), so device-history signals are mostly quiet; a cold first `RTCPeerConnection` can stall the page 0.4-4.5 s on this host for VPN/datacenter visitors (STUN is adaptive: only for phase-1 risk >= Challenge).
* **Fix 15**: highest human risk 7.4 (resi/mobile) / 74.6 (datacenter, balanced) / 92.1 (JS disabled on datacenter) in this run; the VPN split-tunnel-on-GPU-less-VM case (35) was not reproduced. Sensor-phase CHALLENGE fails open, so no FP.
* **Fix 16**: decision-log page queries over 30 days take ~3 s on 10 M rows (overview/rollups fast): M4 index/projection or request_id keyed table.
* **Fix 17**: the rollup `unresolved` can be off by one request whose sensor event lands in the next hour; the raw path is exact.
* Shared-IP flagging (CGNAT): one bot flags an address for every human behind it for 24 h (+0.5 conf) once two distinct bot devices/UA families are seen; mobile/private are never flagged.
* Harness: the ASN-based IP pools have 2-3 addresses per class, so runs must clear `ab:ip:flag*` between bot and human runs; Firefox cannot be pinned to the dev CA (HTTP only); Brave/Selenium/undetected-chromedriver not installed.

## 8. Privacy notes
The sensor collects fingerprinting-grade signals (canvas/WebGL/audio/fonts hashes, hardware class, time zone/language, UA data, optional WebRTC server-reflexive address). It writes **no storage**, reads no battery level, no media-device labels or ids (counts only), no host/LAN/relay candidates, requests no permissions, and talks only to the edge that served the page (and the edge's own STUN). The payload is encrypted with a per-ticket key and single use; the device hash is an HMAC under `AB_FP_HASH_KEY` and only the hash and the derived signals are stored (no raw canvas/WebGL data). `l4.webrtc.publicIps` is the only raw IP in the payload; the edge uses it in memory only. Logs carry `ipHash`, never raw IPs/UAs. A per-probe table with reason and consuming signal is in `sensor/PROBES.md` (the `l3.cdp` and canvas rows were corrected in this task). Operators must disclose the sensor in their privacy notice; clearance cookies (`__ab_clr`) and `__ab_id` are first-party, 30 min / device id.

## 9. Bugs found and fixed in this task
| File | Reason |
|---|---|
| `sensor/src/collect.ts`, `sensor/src/probes/l3.ts`, `sensor/src/types.ts`, test in `sensor/test/unit/core.test.ts` | critical probes first: a stalled main thread dropped every L3 probe (6 of 6 missing) and let webdriver bots and datacenter humans take wrong decisions |
| `api/test/totp.test.ts` | fix 18: replay test pins `Date.now` to mid-step (deterministic) |
| `testing/harness/src/clients/human.ts` | `AB_HARNESS_SPKI`: SPKI pin instead of `--ignore-certificate-errors` for Chromium |
| `testing/harness/src/runner.ts` | `AB_HARNESS_ORG_ID` (labels through the API need the demo org) |
| `testing/harness/perf/*`, `src/scripts/e2e-demo-m2.mjs`, `post-labels.mjs` | new perf/E2E/labels tooling (k6 sensor phase with WebCrypto, one-segment collect client, perf link creator) |
| `sensor/PROBES.md` | stale `l3.cdp` / canvas descriptions |
| `.env` (not tracked) | untouched; `scripts/apple-check.sh prepare` appends `AB_DEFAULT_HOSTS` |

## 10. Fix-list (`docs/tasks/T-027-fixlist.md`, final table appended)
Closed: 1-7, 11, 12, 14 (T-027a); **2, 18** (this task); 9 (policy + measured); 8 (decided: keep 350 ms, data limits noted). Documented: 15, 16, 17 (section 7). **Open**: 10 (real Safari) and M1-11 (Apple check, prepared: `docs/reports/m2/apple-check.md`).

## 11. Headed-browser batch (2026-11-29) - what ran
| Run | Result |
|---|---|
| Bots after fix, 24 headed/headless profiles x 4 modes x n=5 (420 cases, 423 labels) | section 4.4 |
| Firefox humans over HTTP, 75 cases | section 4.1 |
| Humans with the sensor off, Edge + Chrome normal launch, strict/balanced/permissive x n=8 (48 cases) + 6 earlier | **0/48 FP**, every run reached the destination (M1 flow; `matrix-humans-sensor-off-n8/`) |
| E2E with normally launched Edge | section 3 |
| Sensor browser suite (`npm test -w sensor`, headed Chromium + Firefox/WebKit headless) | **66/66 passed** |
| Performance | section 5 |
Conditions for the performance runs: CPU 6-12 % (`Get-Counter`, 8 samples) with the user's Chrome/Edge/explorer and Docker Desktop in the background, no other worker busy at that moment; the first cap-250 and cap-600 attempts failed (path mangling of `AB_EDGE_SENSOR_DIR` by Git Bash: the edge fell back to the M1 token page, p50 10 ms) and were repeated with `MSYS_NO_PATHCONV=1`.

## 12. Recommended M3 priorities
1. PoW/behaviour escalation for the sensor-phase CHALLENGE band (30-80): this is the only way to catch headed stealth automation and anti-detect browsers without FP.
2. Make `bootstrap.sh` upgrade-safe (`--no-recreate` for drifted infra) and add a one-command "matrix prep" (clear flags, set dev hooks, SPKI).
3. Sensor: move heavy device-hash probes off the critical path (worker/OffscreenCanvas) and reconsider the cold-`RTCPeerConnection` stall (start STUN after the verdict probes); target hash completeness > 60 % and page->redirect p50 < 500 ms cold.
4. Real Safari/iOS captures (JA4, H2 order) and the Apple check; TLS profile DB.
5. Shared-IP flag handling for CGNAT (per-device decay), decision-log projection (fix 16), unresolved rollup precision (fix 17).

## 13. Verification and final state
* `scripts/check.sh` pieces: gofmt, `go vet`, `go test ./...`, lint, typecheck (after regenerating the stale `@antibot/contracts` build output, which lacked `perf`), harness 76/76, API 267 passed / 1 skipped, sensor unit 34/34 and **sensor browser suite 66/66 (re-run on 2026-11-29 with visible windows)**. A last full `check.sh` was **not** re-run on branch `m2batch`; its commits change only `docs/` (verified by the supervisor: 0 non-docs files in `milestone-2..m2batch`), so the code checks of `milestone-2` stand.
* The stack is **running in Apple-check mode**: edge on `data/certs/edge-lan.pem` for **192.168.0.145** (Wi-Fi, changed from 172.20.10.3 on 2026-11-29 when the PC moved networks; the VPN adapter "PIA OpenVPN" is active and must be off for a phone to reach the PC), `AB_DEFAULT_HOSTS=localhost,127.0.0.1,192.168.0.207,172.20.10.3,192.168.0.145`, `AB_DEV_DEBUG=1` (dev decisions for the evidence) and `AB_DEV_TRUST_TEST_HEADERS=0` in `.env`. Steps for the person at the PC: `docs/reports/m2/apple-check.md` (firewall rule, `bash scripts/apple-check.sh run 192.168.0.145`, CA on the phone).
* Work of the headed batch is committed on branch `m2batch` (= `milestone-2` + docs); everything before it on `milestone-2`.
