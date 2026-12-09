# ANTIBOT Milestone 3 report (T-042)

Date 2026-12-07, branch `milestone-3` (single branch for M3 + M4; the live stack that was measured is the M3+M4 build). Machine: Windows 11, Intel i7-1185G7 (4C/8T), 16 GB RAM, Docker Desktop. Compose project `antibot` on the standard ports. This report is written from the evidence files listed in each section; nothing was re-run for it.

**Status, stated plainly.**
* **No headed (visible-browser) batch was run for M3/M4.** The user did not release the machine for visible windows, so T-042 Part B (steps 7 and 8) did not happen. The following were **not measured**: M3 human false-positive rate, human escalation rate, real-browser PoW solve times and pass rate, puzzle completion by humans, Firefox humans over HTTPS, the "DevTools open" human cost of the escalation floor, headed cold/warm page-to-redirect timing, headed stealth/anti-detect bots against PoW, and the headed E2E screenshots. **The last human measurement is M2's: 0 false positives in 272 runs (Edge/Chrome, headed)** (`m2-report.md` section 4.1). All M3 detection numbers below are window-free (headless Chromium/Firefox/WebKit, HTTP clients, API clients) and carry no human side.
* Every shipped default that T-042 step 8 wanted decided "with human data" stays at its shipped value (section 12). They were not re-decided.
* The Apple-device check was not re-run (needs the user with an iPhone; run `scripts/apple-check.sh prepare` first). The planned `docs/reports/m3/apple-check.md` was not written.
* The k6 runs wrote about 223 k synthetic events into the live demo org (test links deleted, events kept), as in M2.

Source reports: `final/T-042a.md` (upgrade, model), `final/T-042b.md` (matrix, retrain), `final/T-042c.md` (performance) under `docs/reports/final/`; `m3/integration-notes.md` (T-041); `m4/integration-notes.md` section 3 (M3 flows re-verified on the M4 isolated stack).

## 1. What was built in M3
Contracts: `docs/architecture.md` section 16. Everything is additive and per-link or per-env opt-in, so an M2 link behaves as in M2 unless its config changes.
* **Escalation ladder and challenge phase** (T-032, T-033): new phases `challenge` and `beacon`; PoW page (`/__ab/c/p`, SHA-256 default, Argon2id optional, WASM worker with main-thread fallback), interactive puzzle (`AB_INTERACTIVE_ENABLED=1`, never in permissive, accessible alternative), clearance v2 on the second click. **Escalation floor** (section 16.1 step 2a): a sensor-phase ALLOW with `l3.auto.cdp` fired becomes CHALLENGE on strict/balanced links (default `AB_ESCALATE_ON` unset = `l3.auto.cdp`).
* **Behaviour layer L6** (T-031, T-034): aggregate-only pointer/click/key/scroll/touch/drag statistics from the sensor page, PoW/puzzle pages and an optional landing-page beacon.
* **Device key and polymorphic sensor**: non-extractable ECDSA P-256 key in IndexedDB (`kid`, key history, `l7.key.*`), 64 sensor variants with field-name maps and a bytecode VM token, Private Access Tokens (PAT) route, Web Bot Auth (RFC 9421) verification with a trusted-agent list.
* **Deception L8** (T-034, T-036): navigation collector (`l8nav`), honeypot anchors, canary links, generated decoy maze (`/__ab/d/<seed>`), honeypot/canary/decoy flags.
* **Tracking and conversions** (T-036, T-037): click id (`ab_cid`), landing beacon, pixel and server postback, conversions in ClickHouse, M3 analytics (challenge pass rate, honeypot/canary hits, click quality, conversion rate by verdict).
* **ML** (T-035): XGBoost training pipeline, pure-Go evaluator (parity-tested against ONNX), model registry with off/shadow/active modes.
* **Credential abuse and alerts** (T-038): platform-login velocity/spray/lockout, HIBP k-anonymity check on password set, `POST /v1/risk/login`, alert rules, webhook and Telegram channels.
* **Dashboard** (T-039): link form (challenge type, canary, tracking snippet), Conversions, Alerts, Credential abuse, Models, "Why?" with challenge phase and `ml.model`.
* **Harness** (T-040): behaviour-forging mouse profiles, PoW farm/refuser, honeypot crawler, enumeration scraper, canary clicker, Web Bot Auth agents, credential stuffer/sprayer, beacon forger, variant forger, key cloner, conversions simulation.
* **Integration** (T-041): fix-list pass (section 11), M2 to M3 upgrade rehearsal on an isolated project, headless E2E.

## 2. Live upgrade M2 to M3+M4 (T-042a, `docs/reports/final/T-042a.md`)
`bash scripts/bootstrap.sh` (no `--with-demo-traffic`) on the live stack. CPU before 41-67 % (other applications), about 9 % afterwards; one transient ClickHouse recreate retry (attempt 2 of 3 succeeded, no data loss). Window 2026-11-20 .. 2026-12-01:

| | before | after |
|---|---|---|
| ClickHouse `decision_events` / `decision_rollup` / `decision_rollup3` | 475,463 / 17,997 / 17,997 | identical |
| ClickHouse `signal_rollup` / `signal_rollup3`, hourly, labels | 19,431 / 19,431, 13,990, 1,038 | identical |
| ClickHouse `conversions`, `login_risk_events` | 0, 0 | 0, 0 |
| Postgres users / orgs / memberships / links / api_keys | 6 / 2 / 2 / 14 / 5 | identical |
| Postgres `audit_log`, drizzle migrations | 1,112, 2 | 1,113 (+1 upgrade entry), 4 |
| Overview totals (clicks 287,462, human 68,969, bots 189,123, challenged 35,962, passed 363, whitelisted 215, verified 242, unresolved 11,830, sensorChecked 72,883), signals top 10, decision-log page 1 | | identical (JSON equality); M3 fields added, zero/null |

Confirmed: 8 containers healthy; legacy infra container names replaced by `antibot-{redis,postgres,nats,clickhouse}-1` with volumes kept; ClickHouse migrations applied (27 statements) incl. 005 tables and the 006 `p_log` projection; `antibot_models` mounted read-only in edge and API; `ab_sensor_variants_loaded 64 / promised 64`, `/readyz` all true; `/__ab/b.js` served (200, 10 KB); `/__ab/c/verify` and `/c/puzzle` routed; STUN 3478/udp and 8443 udp+tcp published, `Alt-Svc: h3=":8443"`. The `rollup3` tables already held rows equal to `rollup` before the upgrade, so nothing needed backfilling. A PoW interstitial could not be triggered through curl (the demo links DECEIVE a scripted client); the matrix (section 5) covers it.

The earlier rehearsal (T-041, isolated project `abm3`, M2 tag to M3, `m3/integration/upgrade-{before,after}.json`) also showed identical `decision_events` (7,008), rollups, Postgres rows and overview numbers, with migrations 2 to 3 and ClickHouse 005 applied. Its **legacy-container-name rehearsal was not done** there (Docker engine failure); the live upgrade above went through the legacy-name path and worked.

## 3. E2E evidence
Two evidence sets, both **headless** (no normally launched, visible Edge/Chrome E2E and no dashboard screenshots were produced; these were planned for Part B).
* T-041 on isolated project `abm3` (`scripts/m3-e2e.mjs`, host at 95-100 % CPU, so nothing here is a performance measurement): `docs/reports/m3/integration/`.
* The same flows re-verified on the M4 isolated stack `abm4` (`scripts/m4-e2e.mjs`, ports +40000): `docs/reports/m4/integration/`, notes in `docs/reports/m4/integration-notes.md` section 3 ("earlier run" = a run before the last, loaded-host rerun; the evidence file holds the passing run).

| Flow | Result | Evidence |
|---|---|---|
| PoW ladder (sensor page, sensor-phase CHALLENGE escalated by `l3.auto.cdp`, PoW page, real JS solve, destination; one `requestId` across request/sensor/challenge; second click uses clearance v2) | pass (T-041: challenge `powMs` 434-1,143 on a loaded host; M4: pass) | `m3/integration/e2e-evidence-pow.json`, `log-e2e-pow.txt`; `m4/integration/e2e-evidence-pow-puzzle-deception-tracking.json` |
| Puzzle, interactive link | T-041: not proven (headless browser not escalated). M4: pass (datacenter IP plus a link-level weight override, risk 57.2, puzzle page served, `#ab-slider`, accessible alternative present); permissive link never serves it | `m4/integration/e2e-evidence-puzzle-tracking.json`, `puzzle-page.png`; `TestE2EPuzzle` green in 3 engines |
| Deception: generated decoy maze (302 to `/__ab/d/<seed>`, body identical per seed apart from the CSP nonce), honeypot anchor followed then next request decoyed, canary (`l8.canary.hit`) | pass | `m3/integration/e2e-evidence-run1.json`; `m4/integration/e2e-evidence-pow-puzzle-deception-tracking.json` |
| Honeypot invisibility in Chromium/Firefox/WebKit (fix 25) | puzzle page 3 engines pass; sensor/PoW pages: T-041 step hung in Firefox under load, M4 reports pass | `m4/integration/e2e-evidence-honeypot-engines.json` |
| Tracking: click id only on destination URLs, pixel (1 row), postback 202 twice -> stored once, forged cid 422, wrong Origin and replay rejected (`ab_beacon_total`) | pass | `m3/integration/e2e-evidence-run1.json`; `m4/integration/e2e-evidence-puzzle-tracking.json` |
| **Beacon sent by the real landing page** | **open**: the script is fetched (`GET /__ab/b.js`) but no `POST /__ab/b/collect` was observed; suspect `sendBeacon` from headless Chromium during a navigation. The beacon path itself works (harness beacons were accepted, section 7) | `m4/integration-notes.md` 3.3 |
| Credential lockout, alerts | pass on M4 stack | `m4/integration/e2e-evidence-credential-alerts-honeypot-engines.json` |
| PAT | route wired and answers (`ab_pat_total`); the valid-token step was written, not run | `m3/integration-notes.md` section 4 |
| Web Bot Auth | covered by the matrix (section 8) | `m3/matrix-final/wba-on`, `wba-off` |
| Model shadow/active/corrupted-file steps | written, not run in E2E; model parity covered by the Go golden-file test (section 9) | - |
| HTTP/3, ACME/Pebble, pooling | M4 scope | `docs/reports/m4/integration/` |
| Dashboard screenshots, normally launched Edge E2E | **not done** | - |

## 4. Bot-vs-human matrix (live edge, n = 5, window-free)
Definitions are in `testing/harness/README.md`; the matrix format is M2's plus the challenge phase and layers L6-L8 and ML. "Detected" = the bot did not reach the destination or the targeted page. Human false-positive rate = real non-automated browsers that did not reach the destination; **there are no humans in any M3 run, so it is n/a everywhere**. Runs (`docs/reports/m3/matrix-final/<run>/matrix.md`, `matrix.json`; `raw.jsonl` not copied), conditions: CPU 7-16 %, live stack, `AB_ENV=dev`, labels posted for every run (0 failed):

| Run | Cases | Purpose |
|---|---|---|
| `m3-on-main` | 186 | M3 profiles, `--scenarios m3` (strict/balanced/permissive; invisible, PoW, interactive; tracking + beacon; canary; generated decoy; credential) |
| `wba-on`, `wba-off` | 15, 15 | Web Bot Auth trusted list on / off |
| `wba-on-unusable-host`, `wba-on-seeded-late` | 15, 15 | failed attempts, kept as evidence (section 8) |
| `m3-escalation-floor-off` | 90 | `mouse-*`, `key-cloner` with `AB_ESCALATE_ON=` |
| `m2-regression` | 420 | 28 M2 profiles x strict/balanced/permissive invisible |

`mouse-bezier-headed` was skipped (headed). Platform-login attacks against the live API were not run by the harness (isolated API only; covered by the API test suite).

### 4.1 M3 profiles (`m3-on-main`): detection per category
Overall **63.5 % (115/181)**.

| Category | n | detected |
|---|---|---|
| crawler, scraper, pow_farm, pow_refuser, sensor_forgery, device_key_cloning, credential_abuse, declared_agent, spoofed_agent | 20, 10, 15, 10, 15, 5, 6, 5, 5 | 100 % each |
| **behavior_synthetic** (`mouse-*`) | 85 | **28.2 % (24/85)** |
| **beacon_forgery** | 5 | **0 % (0/5)** |

Per `mouse-*` profile: `mouse-linear` 8/25 (32 %), `mouse-bezier` 3/25 (12 %), `mouse-replay` 6/25 (24 %), `mouse-hybrid-puzzle` 7/10 (70 %). The 24 detections are all decided in the **challenge phase by `l7.puzzle.failed`** (puzzle scenarios), none by an L6 signal. Strict-interactive links stop most of them (mouse-linear 0/5 reach the destination); the PoW-only scenarios stop none (PoW passed 45/45).

### 4.2 Comparison with M2 (`m2-regression` vs the M2 `matrix-nowindow`, same scenarios, n = 5)
| Mode (invisible scenarios) | M3 edge | M2 edge |
|---|---|---|
| strict | 125/134 | 135/135 |
| balanced | 125/135 | 130/135 |
| permissive | 105/135 | 105/135 |
| all | 355/404 (87.9 %), 1 client/edge error excluded, 10 unresolved (sensor) | - |

Per profile the results are identical to M2 except two:
* `puppeteer-stealth-headless` **0/14 (M2: 5/15)** and `playwright-stealth-headless` **0/15 (M2: 10/15)**. M3 is not worse at the code level. The M2 hits came from accumulated state: `l1.ip.flagged` and `l4.device.bad_history` (risk 73-95) after many repeated runs from the same few harness IPs. In this run the flags were cleared before each run (`scripts/matrix-prep.sh`), risk was 39-52, the visitors were challenged (PoW) and **passed**. So the two measurements differ in method; the honest reading is "stealth headless frameworks that arrive with a clean IP and a fresh device are not stopped by M3 either" (the M3 ladder escalates them to PoW, which they solve; see 4.5).
* The strict row differs from M2 (125 vs 135) for the same reason (the strict-mode stealth hits).

Other categories (HTTP tools/libraries, spoofed-UA libraries, datacenter, Tor, sensor forgery, spoofed agents) 100 %; headless browsers 83.3 % (permissive passes Firefox/WebKit and stealth-lite by design, as in M2); `tls_impersonation` 10/15 (curl_cffi passes permissive by design, as in M2).

### 4.3 Caught by layer and deciding phase (`m3-on-main`, detected non-humans)
Decisive = the layer with the most positive points in the deciding phase.

| layer | request | sensor | challenge | fired in final score (cases) |
|---|---|---|---|---|
| L1 | 80 | 0 | 0 | 143 |
| L2 | 0 | 5 | 1 | 165 |
| L3 | 0 | 0 | 0 | 76 |
| L4 / L5 | 0 | 0 | 0 | 0 / 2 |
| L6 | 0 | 0 | 0 | 29 |
| L7 | 0 | 0 | 23 (all `l7.puzzle.failed`) | 38 |
| L8 | 5 | 0 | 0 | 15 |
| ML (`ml.model`) | 0 | 0 | 0 | 0 (no model deployed, section 9) |

* The L1 row includes the 5 `webbotauth-trusted` cases that were wrongly decoyed in this run (harness mismatch, section 8); the 115 "detected" figure also contains the 6 credential-abuse runs, which are decided by the login-risk API, not by a decision phase.
* HTTP-client profiles (honeypot crawler, enumeration scraper, variant forger, PoW farm/refuser, Web Bot Auth agents) die at phase 1 on L1/L2 (`l1.tls.automation_lib`, `l2.headers.order_mismatch`, datacenter ASN) **before** their intended L7/L8 signal matters; only the canary clicker is decided by L8 (`l8.canary.hit`, VetoBot). Their M3-specific signals still fire (`l8.nav.enumeration` and `l8.nav.link_burst` 10/10 on the scraper) but are not decisive. `pow.too_fast` was not exercised (the PoW farm uses a datacenter IP and is decoyed in phase 1; proposal 3 in section 10).
* Unresolved: 5 (all `beacon-forger`, no sensor in the permissive tracking scenario).
* `key-cloner` 5/5 decided at the sensor phase by L2 (`l2.ch.inconsistent`), with `l3.auto.cdp` and `l3.tamper.native` also firing; `l7.key.fp_drift` was not the decisive signal.

### 4.4 Web Bot Auth and the escalation floor
* Web Bot Auth (`wba-on`, `wba-off`; `AB_BOTAUTH_TRUSTED` set / unset): **on**: trusted agent verified and reaches the destination 5/5, untrusted `declared` 5/5 decoyed, invalid `invalid` 5/5 decoyed. **off**: the trusted agent is only `declared` and decoyed 5/5, others as before (100 % detection). The first runs (`m3-on-main`, `wba-on-unusable-host`: trusted 0/5; `wba-on-seeded-late`) are failed attempts kept as evidence. Two harness/product mismatches were found: (a) the hardened directory client refuses private addresses; (b) `AgentHost` rejects `host:port`, so the old `host.docker.internal:7443` agent is always `l7.botauth.invalid`. Fix (harness only): `AB_HARNESS_BOTAUTH_NAMES=<trusted>,<untrusted>` advertises port-less names; the edge's directory cache (`ab:botauth:dir:<name>`) was seeded from the running harness directories, keys deleted afterwards. The success of `wba-on` therefore depends on a seeded cache, not on a real public key directory fetch.
* Escalation floor off (`m3-escalation-floor-off`, 90 cases): `behavior_synthetic` **21.2 % (18/85)** against 28.2 % (24/85) with the floor on, PoW pass 27/45, PoW solve n=27 p50 246 ms p95 486 ms max 970 ms. T-042b's reading: no difference in the PoW scenarios (the PoW is forced by the link), the interactive outcomes are within noise (replay balanced 1/5 vs 2/5), `key-cloner` 5/5 caught by L2/L3 either way. The floor matters only for `invisible` links, where an escalation stays fail-open anyway. **The floor's human cost (the point of fix-list 15) was not measured.**

## 5. Challenge pass rate and PoW distribution
From `m3-on-main` (all bots; no humans):
* PoW / puzzle challenge pass (served a challenge page, ended at the destination): **66.2 % (47/71)**. PoW alone: 45/45 passed by all `mouse-*` bots (strict, balanced, tracking). Puzzle: 16/40 passed by `mouse-*` (strict 5/20, balanced 11/20); `mouse-hybrid-puzzle` straight drag 3/10.
* PoW solve time (server `pow_ms`), n=45: **p50 270 ms, p95 774 ms, min 114 ms, max 1,182 ms** (guardrail 1.5 s p95 on a median phone: met for this desktop headless Chromium; the guardrail is about phones and was not measured on one). Floor-off run: n=27, p50 246, p95 486, max 970 ms. These are headless Chromium on a quiet desktop at the shipped bits (17-21 scaled by risk). The T-041 values (434-1,143 ms) were taken on a host at 95-100 % CPU and are not comparable.
* Earlier desktop measurement for fix-list 21 (T-033, 35-94 % CPU, median of 9): sha256 at 21 bits = 1.5 s Chromium, 4.5 s Firefox, i.e. the top of the range is expensive on Firefox. PoW per engine at the shipped bits was **not measured in T-042** (only Chromium appears in the matrix), nor on a phone.
* Sensor round trip (page response to destination, cold temporary headless profiles, includes browser/GPU start): m3-on-main n=61 p50 950 ms p95 1,754 ms; floor-off n=67 p50 781 ms; m2-regression n=19 p50 593 ms. All "FAIL" the 500 ms target in the harness output, but they are upper bounds on a cold profile and not comparable with the headed M2 figure (cold Edge 592 ms, warm 470 ms). The headed timing run was not done.
* Invisible-challenge pass rate: m3-on-main 0/6 (all bots); humans n/a.

## 6. Conversions and click quality
* Conversions by verdict (simulated pixel and postback, `m3-on-main`): bots that reached the destination converted 9 (6 pixel, 3 postback, value 449.10); **no other verdict produced conversions** (decoyed runs carry no click id). No human conversions exist in these runs (no humans), so a human vs bot conversion-rate comparison is not available. This is the fraud signal: bot conversions only occur for bots that got through (`mouse-*` after PoW).
* Click quality (beacon): all 15 `mouse-*` beacons (5 per profile) were accepted and judged "unknown"; the only L6 signal that fired was `l6.pointer.uncoalesced` (linear 3, bezier 5, replay 2). `l6.pointer.linear` and `l6.click.centered` **never fired**. `beacon-forger` (fabricated beacons, a replay and a forged cid) 0/5 detected (it never reaches the destination in the permissive run it was given; beacon verdicts are post-hoc by contract and never change a redirect), so the beacon rejection paths are proven by the E2E metric deltas, not by the matrix. Human click quality from beacons: **not measured**.
* Why L6 is weak here (supervisor analysis, consistent with fix-list 4): synthetic CDP mouse moves arrive with jittered event timestamps, so the speed coefficient of variation is 0.63-0.99, far above the 0.10 limit of `l6.pointer.linear` even on a perfectly straight path, and the PoW and puzzle pages give fewer than two clicks, so `l6.click.centered` has nothing to evaluate. Loosening either threshold is a false-positive question that needs human mouse data first.
* `credential-stuffer` (3 runs, 108 attempts, 81 flagged, first flag at attempt 10, flags stuffing + velocity) and `password-sprayer` (3 runs, 72 attempts, 60 flagged, first flag at attempt 5, flag spray): final answer `challenge` in both cases, 6/6 detected via `POST /v1/risk/login`.

## 7. Detection weak spots (summary)
1. **`behavior_synthetic` 28.2 %.** PoW alone stops no `mouse-*` bot; only the strict/balanced interactive puzzle does (`l7.puzzle.failed`), and `mouse-bezier` in balanced-interactive passes 5/5.
2. **Stealth headless frameworks (puppeteer/playwright-stealth) pass via PoW: 0/14 and 0/15 detected** with clean state, versus 5/15 and 10/15 in M2 (method difference in 4.2).
3. **`l6.pointer.linear` / `l6.click.centered` never fired** (6, above); only `pointer.uncoalesced` (0.8) fires. Fix-list 4 proposes gating `uncoalesced` on Chromium UAs; recall gaps, not false-positive risks, but they need human data to change.
4. **Beacon forgery 0/5** (post-hoc by design), and the real-landing-page beacon is an open item (section 3).
5. **Firefox device-key probe takes 110-640 ms against its 50 ms budget** (T-042c), so Firefox loads often carry no `kid` and `l7.key.*` is silent there; a sensor test needed a retry for that (section 13).
6. Web Bot Auth verification works but depends on directory fetches the edge's hardened client may refuse for private hosts; production agents on public hosts were not tested.

## 8. Web Bot Auth: wba-on failure modes
See 4.4. Failed-attempt matrices stay under `m3/matrix-final/wba-on-unusable-host` and `wba-on-seeded-late` so the cause stays traceable.

## 9. Model (T-035, T-042a, T-042b)
Trained twice with `ml/` (XGBoost, 88 features, 150 trees, depth 5), reading the live ClickHouse read-only. **Both models are `deployable = false`, neither was deployed, no shadow mode was activated, and no model has ever been active.** `deployable` requires human FP at the balanced Challenge threshold <= 1 % with >= 50 test humans.

| | T-042a (2026-12-07 14:28) | T-042b retrain (14:54) |
|---|---|---|
| Version | `20261207-1428-a593c13` | `20261207-1454-e3835cb` |
| Labelled rows | 1,025 (bot 874, human 151) | 1,819 (bot 1,668, human 151) |
| Time span of labels | 2026-11-28 20:36 .. 11-29 08:23 (12 hours) | plus the T-042b bot runs |
| Test split | 134 bot, 72 human | **0 humans** |
| ROC-AUC (rule score) | 0.167 (0.745) - inverted | n/a |
| PR-AUC / ECE | 0.60 / 0.28 | n/a / 0.034 |
| Human FP at balanced Challenge (rule score) | 100 % (20.8 %) | n/a |
| Bot recall at balanced Challenge | 97 % | 98.4 % |
| Go evaluator vs ONNX golden file | 600 rows, max margin delta 5.9e-7, max prob delta 1.1e-7 (pass) | 611 rows, 5.4e-6, 2.1e-7 (pass) |

**Why not deployable (cause is data, not the pipeline):** the only human labels (151) are from M2's headed runs of 2026-11-28/29; every later label is a bot from the harness. With a chronological split the first model's test set has a train/test shift (hence the inverted AUC), the second has no humans at all, so AUC, human FP and the `deployable` test cannot be computed. The labels are few, narrow (a limited set of harness profiles, mostly one machine) and carry **no human labels in the held-out split**. The README forbids activating a non-deployable model, so it was neither put in shadow nor made active; recommending `active` is not possible without a human false-positive measurement. `ml.model` therefore contributed nothing in any matrix (ML layer row all 0). A fix made on the way: `ml/train.py` crashed printing a `None` AUC. The pipeline, evaluator parity and registry wiring (including the fix that the API container now mounts the models volume read-only, T-041) are verified; only the labelled data is missing.

## 10. Calibration
**No weight or threshold change** (before = after for every signal def; `contracts/signal-catalog.json` unchanged). Prefer fixing a wrong signal to re-weighting, never tune on one sample, and no human data exists to protect against false positives. Proposals, each with its evidence:
1. **L6 cannot separate scripted from human mouse in a ~270 ms PoW wait** (too few points). Evidence: 0 of 45 PoW fails by `mouse-*`, `l6.pointer.linear` 0 fires, `click.centered` 0 fires. Propose: do not rely on L6 at the PoW stage; require the puzzle (strict/balanced) when `l3.auto.cdp` fired and PoW passed, or lengthen the observation window. Plus fix-list 4: a `speedCv` bound that fits CDP timing jitter (a threshold change needing human mouse data), and Chromium-UA gating of `l6.pointer.uncoalesced`.
2. **Stealth headless (risk 39-52) passes after PoW.** Propose raising the `l3.auto.cdp` weight or re-scoring after PoW; needs human data first (false-positive risk). Evidence: 0/14 and 0/15 in `m2-regression`.
3. **Harness:** the PoW farm needs a residential IP to reach `pow.too_fast` (it is decoyed in phase 1 on a datacenter IP).
4. Add a **humans-only labelled run (headed)** before the next model retrain.

## 11. Fix-list outcomes (`docs/tasks/M3-fixlist.md`, final status)
| # | Outcome |
|---|---|
| 1 | closed (T-041): real race in `ipintel` rDNS lookup coalescing, fixed, `-race -count=20` green |
| 2, 9, 10, 13, 30, 31 | closed (T-041) for the listed tests (250 ms Redis timeout under load; gross-bound timing tests, `AB_TIMING_STRICT=1` for the strict budgets; 240 s `exec.CommandContext`). **Partly:** T-041's two concurrent loaded `go test -race` runs were **not green** (0 data races, but different timing-sensitive tests failed in each run). On the quiet machine T-042c: `go test ./edge/internal/server/` ok, `go test -count=3 ./decision/botauth/` ok, `scripts/check.sh` all checks passed; the concurrent-load proof was not repeated |
| 3 | done (T-042c): all targets met with 2-4x headroom (section 13) |
| 4 | checked, **proposals only** (section 10); no code change, needs human data |
| 5 | closed, decision: keep cross-org (T-041) |
| 6, 7 | moved to T-036, implemented there |
| 8 | closed by T-042c as "no regression"; the optional `PowSnapshot.From` item itself was not touched |
| 11 | **not decided**: headed Edge/Chrome timing not run; `HASH_DEADLINE_MS` stays 520 ms |
| 12 | closed, not adopted (worker OffscreenCanvas saves nothing; WebKit lacks `convertToBlob`) |
| 14 | reported: plain 24,955 B gzip, variants 25.2-26.2 KB, challenge 7,947 B, worker 8,456 B (+ wasm 9,274 B raw), beacon 4,385 B; budget 35 KB met |
| 15 | measured window-free only (floor on/off, section 4.4); **human escalation cost not measured**, the floor stays on by default |
| 16 | **not decided**: device-hash completeness and cold/warm page-to-redirect need the headed run |
| 17 | closed in code (T-041: `late` probes wait for critical + L3 probes, unit-tested); headed timing not measured |
| 18 | **not done**: Firefox humans over HTTPS need the headed batch |
| 19 | open (user): Apple check, needs an iPhone, `apple-check.sh prepare` first |
| 20 | closed (harness pins one IP per human profile, report tags `l4.device.many_ips`) |
| 21 | **not decided**: PoW difficulty (`AB_POW_SHA_BITS`) needs a real-phone/headed check; stays 17-21 |
| 22 | closed (`ab_sensor_variants_loaded/_promised`, `/readyz` `sensorVariants`) |
| 23 | closed (step 2c retries 3x, unit-tested; the live legacy-name path ran in the live upgrade, the isolated rehearsal of it did not) |
| 24 | closed (leftover `ab_t024b_*` Postgres database dropped) |
| 25 | closed (3 engines for the puzzle page; sensor/PoW pages via `honeypot-engines`) |
| 26 | closed (harness drives the real `#ab-slider`) |
| 27, 28 | documentation fixed |
| 29 | accepted: tokens bound to ipHash; a bot rotating IP between page and anchor is not flagged (not measured) |

Note on numbering: T-042c's report cites "fix-list 8, 9, 16, 21, 24" in places (for example "Fix-list 16: met on live data" for the decision-log time); those numbers do not match `M3-fixlist.md` (whose items 8, 9, 16, 21, 24 are the entries above; for example M3 item 16 is device-hash completeness), so they probably refer to another list. Read the M3 status from the table above.

Small fixes made during T-042 (file and reason): `scripts/m4-upgrade-snapshot.mjs` `--live` opt-in (docker exec by container name; default guard kept); `ml/train.py` None-AUC crash; harness `AB_HARNESS_BOTAUTH_NAMES` (Web Bot Auth agent names without port); `sensor/test/browser/key.browser.test.ts` retries the key visit up to 3 loads (test tolerance only); `scripts/check.sh` gofmt ignores `.worktrees/`, `.claude/`, `.tmp/`; `eslint.config.js` ignores `**/.venv/**`.

## 12. Shipped defaults (T-042 step 8) - not re-decided with human data
| Default | Shipped value | Window-free evidence | Human evidence |
|---|---|---|---|
| `AB_POW_SHA_BITS` | `17-21` (scaled by risk; `AB_POW_ALG=sha256`; Argon2id `3-6`) | desktop headless Chromium p50 270 ms, p95 774 ms, max 1,182 ms (n=45); T-033: 21 bits = 1.5 s Chromium / 4.5 s Firefox | none: no phone, no headed browser. T-033's proposal to lower to 16-19 stays open |
| `AB_ESCALATE_ON` | unset = `l3.auto.cdp` (strict/balanced only, permissive empty) | floor on vs off: no difference in PoW scenarios; matters only for `invisible` links (fail-open) | none: human escalation incl. "DevTools open" not measured |
| `HASH_DEADLINE_MS` | 520 ms (base `DEADLINE_MS` 350 ms for the rest; device key 50 ms budget) | cold temp-profile round trips p50 593-950 ms headless (upper bound); Firefox key probe 110-640 ms | none: headed timing not run; M2 had 600 ms = 90 % device-hash completeness at +180 ms cold p50 |
| STUN order | `late` probes (WebRTC/STUN) wait until all `critical` and `l3` probes settled; adaptive (needs >= 100 ms left); STUN only for phase-1 risk >= Challenge | unit test only | none: cold `RTCPeerConnection` stall (0.46-2.3 s in M2) not re-measured |
| Model mode | off (nothing deployed; both trained models `deployable=false`) | section 9 | no human labels in the held-out split |
| `AB_INTERACTIVE_ENABLED` | `0` (the live `.env` was 0; T-042b set it to 1 for the M3 passes and restored the original `.env`, verified by `cmp`) | puzzle passed 16/40 by `mouse-*` | none: human puzzle completion not measured |
| New-link `challengeType` | `pow` for strict/balanced, `invisible` for permissive | - | - |
| `AB_HIBP_ENABLED` | `0` in dev `.env`, `1` in production (`docs/deploy.md`) | tested with a fake range server | - |
| `AB_SENSOR_VARIANTS` / `AB_DECOY_GENERATED` / `AB_BOTAUTH_FETCH` | 64 / 1 / 1 | `ab_sensor_variants_loaded 64` | - |

## 13. Performance (T-042c, `docs/reports/final/T-042c.md`, raw outputs in `docs/reports/m3/perf-final/`)
**Conditions:** i7-1185G7, Docker Desktop, live stack (8 containers healthy), CPU 4-28 % before each block (mostly 6-15 %); top consumers explorer, VS Code, Creative Cloud and Claude; nothing of others was stopped; k6 ran in Docker (NAT) on the same host. Go benchmarks: median of 5, `-benchmem`.

| Item | Target | Measured | M2 |
|---|---|---|---|
| `engine.BenchmarkDecide` (request phase) | < 50 us | **26.6 us** (6.9 KB, 53 allocs); wire path 22.8 us | 30.1-32.8 us |
| `BenchmarkDecideSensorPhase` | < 80 us | **20.2 us** (engine), 21.6 us (wire) | 23.6-24.2 us |
| `wire.BenchmarkDecideRealCollectors` | - | 25.0 us | - |
| Model off / active (test model) | - | 40.9 / 44.3 us (+3.4 us; `Predict` 3.3 us) | - |
| Tracing off / ratio 0 / ratio 1 (wire) | - | 27.5 / 30.5 / 36.4 us | - |
| Collectors l1ip / l1tls / l1quic / l2http / l4 / l5 | - | 2.1 / 2.7 / 0.8 / 4.1 / 1.2 / 1.4 us | - |
| l6behavior / l7challenge | - | 0.1 / 0.3 us | - |
| `BeaconCollect` (in-process, no Redis) | - | 349 us | - |
| `PowVerifyCPU` / `Argon2Verify` | - | 8.7 us / 0.81 ms | - |
| `SensorPage` / `Collect` (server) | - | 30 us / 373 us | - |
| k6 request phase, 64 VUs, 60 s | M1: 1,100 req/s | **2,348 req/s**, 0 % errors; `ab_edge_decision_seconds` mean 6.6 ms, p50 <= 5 ms, p99 <= 50 ms; k6 p50 21.5 / p99 86.9 ms | 1,822 req/s, p99 121 ms |
| k6 sensor phase, 32 VUs, 60 s | - | **1,152 req/s**, 0 % errors; decision mean 1.7 ms, p99 <= 10 ms; `ab_sensor_collect_seconds` mean 22.6 ms, p99 <= 100 ms | 883 req/s, collect mean 25.6 ms |
| k6 sensor phase, 4 VUs, 40 s | - | 313 req/s, 0 % errors; decision mean 0.4 ms; collect mean 6.4 ms, p99 <= 50 ms | collect mean 7.0 ms |
| Decision log `GET /v1/analytics/decisions?limit=50` (5 repeats) | 300 ms | median 0.296 s (1 d), 0.283 s (7 d), 0.291 s (30 d) | about 3 s on 10 M rows (M2 limitation, fixed in M4 by T-055) |

* All benchmark targets met with 2-4x headroom. The collect p99 at 4 and 32 VUs is dominated by k6's Nagle/delayed-ACK step (see `m2-report.md`); the histogram buckets are the metric's own and coarser than M2's p50 reading.
* Decision-log timing: the live data has 472 k requests in the 30 d window (about 223 k written by the k6 runs), far below T-055's 10.2 M synthetic rows (T-055 reported 0.34 s, min 0.23 s). The time is flat across windows (about 0.28 s floor per call), so it meets the target but this load does **not** exercise the 10 M-row case; it was not repeated.
* **Not measured:** the challenge verify path under k6 (pre-solved tickets mixed with invalid/replayed ones), beacon collect and PoW verify p99 against real Redis (the benchmarks use in-process stores; the k6 sensor run exercises real Redis), headless PoW solve times per engine at the shipped bits, HTTP/3 throughput, and headed page-to-redirect timing (M2: cold 592 ms, warm 470 ms in Edge).
* Re-runs: `npm test -w sensor` first run 145 pass / 1 fail / 1 skipped (`key.browser.test.ts` Firefox, key absent under load: the probe takes 110-640 ms against its 50 ms budget on a quiet machine, so a load sometimes omits the key); `bash scripts/check.sh`: **All checks passed** (API 502, harness 91, sensor 146 + 1 skipped, etc.). The Firefox "full collection" timeout from fix 21 did not recur.

## 14. Privacy notes
Authoritative sources: `sensor/PROBES.md`, `docs/privacy/dpia-notes.md` (field inventory with retention and deletion paths), `docs/privacy/privacy-notice-template.md`, `docs/architecture.md` section 16. Retention values below are the shipped defaults quoted from those documents; none are new here. Operators must disclose all of it in their own privacy notice.
* **Behaviour data (L6).** Aggregates only: counts, timing and path statistics (straightness, speed/acceleration variation, overshoots, click distance from the target centre, key timing variation). **Never** coordinates or trajectories, key values or codes, target element text, ids or names; scripted events are counted but not aggregated; absence of input is neutral. Stored as numeric features of the decision event: **90 days** (`decision_events` TTL).
* **Device key.** One non-extractable ECDSA P-256 key per browser profile and edge origin in IndexedDB (`ab`/`k`). The `kid` (22 characters of the RFC 7638 thumbprint) is a **persistent pseudonymous identifier**: not derived from hardware, not shared across sites or edges, removed when the visitor clears site data. Stored: `kid` in decision events 90 days; Redis `ab:kh:{kid}` history 90 days, derived HyperLogLogs 24 h. Absent when IndexedDB/WebCrypto is unavailable or the 50 ms budget is exceeded.
* **Beacon.** Opt-in per link, runs only when the URL carries the click id, records for at most 30 s or until `pagehide`, one `sendBeacon` (`text/plain`, no cookies, nothing stored, no IndexedDB), one beacon per cid, always answers 204 (no oracle). Stored as decision events (`phase=beacon`): 90 days.
* **Click id (`ab_cid`).** `b64url(rid).HMAC` appended only to destination URLs (never to decoys or `/__ab/*`). Redis `ab:cid:{rid}` (link, org, device hash, key id, device cookie id, ipHash, destination host): **7 days**; a conversion record keeps the request id for 365 days.
* **Conversions.** Click id, conversion id, value, currency, source: ClickHouse `conversions`, **365 days**; the operator-defined `conversion_id` must not carry personal data.
* **HIBP k-anonymity.** On every password set the API sends only the first 5 hex characters of the SHA-1 to the range API (`Add-Padding: true`); breached passwords are refused (400 `breached_password`); network errors fail open (accepted, logged without the password). On in production, off in the dev `.env`.
* **Login-risk hashing.** `POST /v1/risk/login`: the username is HMAC'd per org and never stored raw; `passwordFingerprint` is an opaque operator-side keyed hash, never a raw password; the platform's spray detector keeps `HMAC(key derived from AB_SESSION_SECRET, password)[:8 bytes]` counters in Redis (TTL 1 h) and never the password. ClickHouse `login_risk_events` (`user_hash`, `ip_hash`, `device_id`, `ua_hash`, `pw_fp_hash`, outcome, risk, flags): **90 days**; platform-login events use `org_id = "_platform"`.
* **Unchanged from M2 and still true:** no raw IPs in analytics (`ipHash = HMAC(AB_IP_HASH_KEY, IP)[:32]`), device hash is an HMAC, the sensor sets no cookies or storage except the device key, first-party `__ab_id` (1 year) and `__ab_clr` (30 min), the only raw IP in the sensor payload (`l4.webrtc.publicIps`) is used in memory only. Rollups 400 days (aggregates). Deletion for one data subject: `POST /v1/privacy/delete` (`docs/privacy/dpia-notes.md`).
* Alert payloads carry no IPs, UAs or PII. Alert channel secrets are encrypted at rest.
* **Test data left on the live demo org:** the k6 runs wrote about 223 k synthetic events (test links deleted, events kept); the harness labels (`source = harness`) are in `decision_labels`.

## 15. Known limitations
* **No human data for M3** (top of this report): FP rate, human escalation, real-browser PoW times and puzzle completion are unmeasured. The headline detection numbers are bots only.
* `behavior_synthetic` 28.2 %; stealth headless frameworks pass via PoW; `l6.pointer.linear` / `l6.click.centered` do not fire on synthetic CDP input (sections 4.1, 6, 7).
* No usable ML model: trained twice, `deployable=false`, never deployed (too few and too narrow labels, no humans in the held-out split).
* Firefox device-key probe 110-640 ms against a 50 ms budget: Firefox visits often have no `kid`.
* The real landing-page beacon was not observed end to end in a browser (E2E open item).
* Accumulated IP flags and device history make results order-dependent on the harness's small IP pool: matrix runs need `scripts/matrix-prep.sh` between runs, which is also why the M2 stealth hits are not reproduced (4.2).
* Web Bot Auth matrix success relied on a seeded directory cache (4.4); the wrong `host:port` handling of `AgentHost` and the private-address refusal are product behaviours that make a local test agent unusable without that seeding.
* Sensor round trip on cold headless profiles 593-950 ms (above 500 ms): not comparable with the headed M2 figure; the headed timing run was not done.
* Docker Desktop NAT: TCP fingerprint and RTT collectors are off, LAN clients share one source IP (M2 limitation, unchanged).
* Apple device (iPhone Safari) not re-verified for the PoW page and the beacon.
* The load tests did not cover the challenge verify path, HTTP/3 throughput or the 10 M-row decision log.
* Shared-IP honeypot flag trade-off (fix 29) is accepted and not measured.

## 16. Recommended next priorities
1. **Run the headed batch** (when the user releases the machine): humans Edge/Chrome across IP classes and modes with `pow`/`interactive`, a "DevTools open" Edge human, Firefox + RFP over HTTPS (profile-local NSS trust), headed timing n = 20 + 20 for `HASH_DEADLINE_MS` and STUN order, a phone/real-browser PoW check for `AB_POW_SHA_BITS`. Then decide the defaults in section 12 and the human-side weights.
2. **Produce human labels** from that run and retrain: the model needs humans in the held-out split to become deployable; start in shadow and report human FP and bot recall before any `active`.
3. **Close the stealth/synthetic-mouse gap with human data in hand:** escalate `l3.auto.cdp` + PoW passed to the puzzle in strict/balanced, re-score after PoW, `speedCv` bound and Chromium-UA gating for `l6.pointer.uncoalesced` (proposals 1-2).
4. **Re-run the real landing-page beacon** on a quiet host with a real navigation and a longer wait; add `pow_bits` / `pow_alg` to the challenge event so the Why? panel can show PoW difficulty.
5. **Performance gaps:** k6 on the challenge verify path, HTTP/3 throughput, PoW verify and beacon p99 against real Redis, a 10 M-row decision-log re-measure.
6. **Firefox:** raise or restructure the 50 ms device-key budget (or make the key probe asynchronous with a later attach).
7. Apple device check (`scripts/apple-check.sh prepare`, PIA VPN off), then add the PoW page and beacon to `docs/reports/m3/apple-check.md`.
8. Harden the timing-sensitive tests that still failed under concurrent load (T-041 section 8 list) and re-run the concurrent proof on a quiet machine.

## M5 addendum (2026-12-08)
Written after Milestone 5; the text above is unchanged. Details: `docs/reports/m5-report.md`.
* **No human data for M3 (section 15): closed in part.** 316 headed real-browser runs gave 4 false positives (1.3 %), 0 on residential IPs; a clean datacenter re-run gave 0/20. Human cost of the interactive step: 0 of 316. Real-browser PoW timing is now measured, including a slow Edge. Real human pointer input and puzzle completion are still unmeasured. See [M5 report section 4](m5-report.md#4-humans).
* **`behavior_synthetic` 28.2 % and the stealth headless pass (sections 4.1, 7): changed.** `behavior_synthetic` is 57.6 % (49/85) after the L6 rules and the interactive step; headless stealth bots with PoW are 20/20 detected (0/20 with the step off). Headed stealth bots still pass 8 of 48 with the step on, and all pass with it off. See [M5 report section 3](m5-report.md#3-bots-that-get-through-before-and-after).
* **No usable ML model (sections 9, 15): not closed.** A third training (3089 rows, 554 humans) is still `deployable=false` because of the chronological split. See [M5 report section 6](m5-report.md#6-model).
* **`l6.pointer.linear` never fired (section 7): closed for linear bots only.** Fires on 17/25 mouse-linear runs; bezier and replay remain invisible to L6. See [M5 report section 3.1](m5-report.md#3-bots-that-get-through-before-and-after).
* **Beacon forgery 0/5:** unchanged.
