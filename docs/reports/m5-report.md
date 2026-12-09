# ANTIBOT Milestone 5 report (T-065a)

Date 2026-12-08, branch `milestone-3` (single branch for M3, M4 and M5; tag `m5` is set by the supervisor). Machine: Windows 11, Docker Desktop, live compose project `antibot`. Written from existing evidence files only; nothing was re-run for this report. Every number names its source file; where two sources differ this is said. Fix-list numbers refer to `docs/tasks/M5-fixlist.md` unless marked M4 or M3.

**Status and honesty.** M5 is the first milestone with real headed browsers (Edge, Chrome, Firefox) driven by the harness, so the human false-positive rate is measured again. Even so, **no real human pointer input was measured, no human completed a puzzle, real Edge with enhanced security was not tested, and the retrained ML model is not deployable.** Helm on kind, `actionlint` and `shellcheck` were not run (tools not installed; tool downloads were denied by the permission system). GitHub CI was not run, by the user's choice. Section 3.3 states plainly what still gets through.

## 1. What was built in M5 (architecture section 18)
| Area (section) | Built | Task |
|---|---|---|
| 18.1 Bot action `notfound` | Dashboard label "Show a 404 page". Request phase answers byte-identically to an unknown slug (status, headers, body). Later phases (sensor, PoW, puzzle, captcha verify) answer the link's own URL and set marker `ab:nf:{linkId}:{ipHash}` (600 s), so the bot ends on a 404. Event outcome `bot_404`, counted as bot traffic | T-060 |
| 18.2 External CAPTCHA providers | Org setting `none` (default), Turnstile, hCaptcha, reCAPTCHA v2, reCAPTCHA v3 (min score). Secret AES-256-GCM encrypted (key derived from `AB_CAPTCHA_KEY`), never returned by the API, never in Redis in plaintext. New challenge type `captcha`; optional replacement of the built-in puzzle in the interactive step (`useForInteractive`). Server-side verification (3 s timeout, hostname and timestamp checks, v3 score and action). **Provider errors fail open** (ALLOW; metric `ab_captcha_verify_total{result="error"}`). Signals `l7.captcha.solved` (0), `failed` (3.0), `low_score` (2.0). Edge routes `GET /__ab/c/k`, `POST /__ab/c/captcha`. The provider sees the visitor's IP and browser data | T-061 |
| 18.3 Interactive step after PoW | In strict/balanced, when the post-PoW outcome would be ALLOW (direct, or an ambiguous CHALLENGE the fail-open would let through) **and** escalation evidence exists (`Decision.EscalatedBy` or `l3.auto.cdp` points > 0), the visitor gets the built-in puzzle or the provider CAPTCHA. Controlled by `AB_ESCALATE_INTERACTIVE` (default `1`) | T-061, fixed in T-063c/d |
| 18.4 L6 pointer signals | New aggregate fields `stepCv` and `turnMax`; `l6.pointer.linear` widened (`speedCv <= 0.10` **or** `stepCv <= 0.05`); new `l6.pointer.synthetic` (weight 1.5) | T-062 |
| 18.5 HSTS option | `AB_EDGE_HSTS`: sent on every HTTPS response (TLS and HTTP/3); default `max-age=31536000` when `AB_ENV=prod`, off in dev, `off` disables; never on plain HTTP | T-060 |
| 18.6 HTTP/3 measurement | `testing/load/h3load` (quic-go client), switch `AB_QUIC_CAPTURE` (default `1`; `0` = HTTP/3 without the Initial-capture wrapper), HTTP/2 comparison with k6 (`testing/load/h2.js`) | T-063a, T-063b |

Supervisor fixes after review: the API rejects a CAPTCHA provider change without a new site key and secret (`400`; fix 4, f257e64), and the dashboard link detail page no longer crashes (hook order; fix 17, f257e64). The live API and dashboard run both.

Provider tests (`docs/reports/m5/captcha/README.md`): headless Chromium, real siteverify endpoints, published test keys. Turnstile, hCaptcha and reCAPTCHA v2: the pass case reached the destination, the fail case (rejected secret) got the decoy. **reCAPTCHA v3 has no real-endpoint E2E in this evidence** (the README lists three providers); it is covered by unit and fake-siteverify tests only.

## 2. Live upgrade M4 to M5 (T-063b, `docs/reports/final/T-063b.md`, `docs/reports/m5/upgrade-live-{before,after}.json`)
* **Window** 2026-11-20..2026-12-01. API overview, signals and decision-log JSON identical before and after. ClickHouse rows identical except `login_risk_events` 186 to 187 (the bootstrap's demo login). Postgres identical except `audit_log` +1 (the upgrade entry) and migrations 4 to 5 (`0004_t061_captcha`). ClickHouse migration 007 applied (`captcha_provider`, `captcha_status` columns).
* **`.env`**: only the keys `AB_CAPTCHA_KEY` and `AB_ESCALATE_INTERACTIVE` were appended; no existing key changed.
* **State**: 8/8 containers healthy; the dev edge sends no HSTS (dev default is off). `GET /__ab/c/k` without a valid ticket answers 404 as documented.
* **notfound spot check**: curl and python-requests UAs got a 404 byte-identical (minus Date) to an unknown slug.
* **Build trouble (fix 8, open):** the first bootstrap was killed by the worker's own `timeout 580`; the edge sensor-variant Docker build then stalled about 25 minutes without CPU or output before finishing; the third run was clean. Unexplained; a progress/timeout note for the runbook is suggested if it recurs.

## 3. Bots that get through: before and after
Sources: before = M3/M4 T-042b (`docs/reports/m3-report.md`, `docs/reports/m4-report.md`); after = T-063c (`docs/reports/m5/matrix/README.md`), T-063d (`docs/reports/m5/matrix/escalation-fix.md`), T-064b (`docs/reports/m5/e2e/README.md`, `docs/reports/final/T-064b.md`). Matrix runs are headless, n = 5; "detected" = did not reach the destination.

### 3.1 Per category
| Category | Before (T-042b) | After (T-063c unless noted) |
|---|---|---|
| `behavior_synthetic` (85 runs) | 28.2 % (24/85) | **57.6 % (49/85)** |
| mouse-linear / bezier / replay / hybrid-puzzle (25 / 25 / 25 / 10) | 8 / 3 / 6 / 7 | 13 / 11 / 19 / 6 |
| Crawler, scraper, pow_farm, pow_refuser, sensor_forgery, device_key_cloning, credential_abuse | 100 % | 100 % |
| `beacon_forgery` | 0/5 | 0/5 (unchanged) |
| Overall | 63.5 % (115/181) | 76.0 % (130/171); the denominators differ because the three Web Bot Auth profiles were not re-run |
| 28 M2 profiles, invisible links (420 cases) | strict 125/134, balanced 125/135, permissive 105/135 | 124/133, 124/134, 105/135; the only differences are 2 client errors; no regression |

Decisive layer: L6 12 cases (was 0), L7 35 (was 23); `l6.pointer.linear` fired in 18/85 runs, `synthetic` in 12/85. **Most of the bezier/replay gain is the section 18.3 puzzle escalation, not L6**: 44 of 85 mouse runs were sent to the interactive step, and the harness drag then failed the puzzle. Bezier and replay never fire the new L6 rules, by design (`docs/reports/m5/l6/README.md`: linear 0 to 12 of 12 runs per scene, bezier and replay 0 to 0). In 3 bezier runs the harness found no puzzle handle.

### 3.2 Stealth headless (puppeteer and playwright stealth, `pow` links)
| State | Result | Source |
|---|---|---|
| Escalation off (M3/M4 behaviour) | 20/20 reach the destination | T-063c run 2 |
| Escalation on, first build | 8/20 get the puzzle (playwright balanced 5/5, strict 0/5; puppeteer balanced 1/5, strict 0/5); a still-ambiguous CHALLENGE failed open to the destination (fix 1) | T-063c |
| Escalation fixed (6c3f1d2) | **20/20 interactive step, 20/20 detected** (`stuck_puzzle`, reason `escalation`, `l3.auto.cdp` fired 20/20) | T-063d |
| Invisible links (no PoW, so no escalation) | still 0/15 each for puppeteer and playwright stealth | T-063c run 3 |

The stealth client does not drag, so a served puzzle ends as `stuck_puzzle` (counted as detected): this shows the step is served, not that a puzzle solver is stopped.

### 3.3 Headed bots (T-064b, n = 3 per cell, strict/balanced `pow` and `interactive` links; "passed" = reached the destination)
| Profile | Escalation on | Escalation off |
|---|---|---|
| puppeteer-stealth-headed | 0/12 passed | all 24 passed together with the other three profiles (strict and balanced pow, `AB_ESCALATE_INTERACTIVE=0`) |
| playwright-stealth-headed | 2/12 | |
| antidetect-noise | 4/12 | |
| mouse-bezier-headed | 2/12 (one after solving the puzzle) | |

The passes with escalation on are runs where the timing-based `l3.auto.cdp` did not fire (risk 7-17, nothing else catches them). Positive control on the final build: headless stealth 6/6 served the puzzle. T-064b states "about 75 % caught"; a recount of the raw runs (`docs/reports/m5/e2e/runs/n-bots-esc1`, `o-bots-esc0`) gives 40 of 48 caught (83 %) over `pow` and `interactive` links, and like-for-like on `pow` links only **19 of 24 (79 %) with escalation on against 0 of 24 with it off**.

### 3.4 What still gets through (plainly)
* **Headed stealth and anti-detect bots**: 8 of 48 passed with escalation on (fix 25). The only escalation evidence is `l3.auto.cdp`, a timing probe; when it does not fire, nothing else stops them. They need a second escalation evidence that never fires on humans (M6).
* **Everything, if escalation is off**: 24/24 headed bots and 20/20 headless stealth bots pass.
* **Stealth headless on invisible links**: 0/15 each; the escalation only applies after a PoW.
* **Bezier and replay mouse bots** are invisible to L6 and caught only by the puzzle (fix 10); headed linear and replay bots were not run.
* **`beacon_forgery`**: 0/5, unchanged since M3 (fix 11).
* **Provider outage or misconfiguration** fails open by contract; there is a metric but no alert yet (fix 5). The API now refuses the common misconfiguration (provider change without new keys).
* **An unverified crawler UA** claim from a non-datacenter IP is not penalised (risk 48.5, from `l1.tls.automation_lib` alone, fix 12): permissive mode lets it through, balanced and strict challenge it.
* **A Chromium bot claiming Firefox** would have skipped the interactive step under a UA-only Firefox exemption. The supervisor tightened the gate (commit 995265a, live edge): `l3.auto.cdp` is skipped only when the UA claims Firefox **and** phase 1 had `l1.tls.browser_match`, because `l3.auto.cdp` is the only section 18.3 escalation evidence.

## 4. Humans
### 4.1 False-positive rate (T-064a, `docs/reports/m5/e2e/README.md`; T-064b)
316 real-browser runs (Edge, Chrome, Firefox; residential, mobile, datacenter IPs; default, de-CH, dark, small window, private, DevTools, no-JS, RFP; n = 3-5 per cell).
| Cell | n | False positives |
|---|---|---|
| All | 316 | 4 (1.3 %) |
| Residential IP | 184 | 0 |
| Mobile IP | 50 | 1 (stuck sensor, no decision event) |
| Datacenter IP | 70 | 3 (2 sensor-phase decoys, 1 DevTools PoW timeout) |
| Privacy (InPrivate/Incognito, RFP) | 43 | 0 |
| JS disabled (residential), Firefox (default, RFP) | 12, 30 | 0, 0 |

M2: 0/272 (`docs/reports/m2-report.md`). The three datacenter FPs come from a harness artefact: all fresh temp profiles share one device hash, so `l4.device.many_ips` and later `bad_history` fire (fix 19). **Clean re-run (T-064b, `--clear-flags-per-case`, Edge and Chrome, strict and balanced pow, datacenter, n = 5): 20/20 reached the destination, 0 FP** (before: 3/70 on datacenter cells).

### 4.2 Human cost of section 18.3
Humans got the interactive step **0 of 316** (T-064a), with and without DevTools (n = 30 DevTools runs), and 0 in the T-064b runs; the fix list records 0 steps in 396 runs. 32 humans (datacenter only) were served a PoW; 31 passed, one Edge run with DevTools open timed out. Turnstile (test keys, flow only): 13 humans served, 13 reached the destination (6.6-7.6 s p50 round trip).

**Firefox finding (fix 18).** 1 of 15-20 default Firefox runs fired `l3.auto.cdp` and would have got the puzzle. Cause: Firefox's clamped timer makes the sensor's `console.debug` cost base 0 (ratio 33; 21 of 300 single samples at 6 or more), not the automation driver. After the gate (UA and TLS match): 0/20 fired, 0 steps; all 40 Firefox runs had the TLS match; Firefox bots stay caught by `webdriver`.

### 4.3 Real-browser PoW timing (server `pow_ms`, datacenter IP, strict pow)
| Browser | p50 / p95 | Source |
|---|---|---|
| Chrome | 446-588 ms / 1.5-2.6 s (T-064a); 412 / 534 ms (T-064b) | `m5/e2e/README.md` |
| Edge | 1.36-1.57 s / 1.8-6.8 s (T-064a); 841 / 1963 ms (T-064b, noisy) | same |
| Edge, DevTools open | 1.4-1.8 s / 4.7-10.7 s | same |
| Edge `--js-flags=--jitless` | 2490 / 6227 ms, 2/5 stuck | T-064b |
| Chrome `--jitless` | 5/5 decoyed (`l3.wasm.anomaly`) | T-064b |
| Edge with `msEdgeDisableEnhancedSecurityMode` | 1188 / 7173 ms (no effect) | T-064b |

**Edge finding (fixes 13, 22, 24).** Edge was about 3 times slower than Chrome on the same machine in T-064a; T-064b's default-Edge re-run was faster (841 ms p50) but noisy. The hypothesis was Edge enhanced security (JIT off on unfamiliar sites). It could not be confirmed: enhanced security cannot be switched by launch flag or profile preference. Turning the JIT off does slow PoW about 3 times. **Risk:** a JIT-less visitor (a real Edge user with enhanced security) may hit `l3.wasm.anomaly` or time out; this was not measured on a real Edge with the feature on. Under parallel load PoW p95 was 1.48 s in the matrix (T-063c), near the 1.5 s guardrail.

### 4.4 Still unmeasured
* **Real human pointer input.** Harness humans produce no pointer events. `l6.pointer.*`, `click.centered` and `drag.robotic` fired on 0 of 356 human runs, which says nothing about real hands (fix 23). The L6 weights remain starting values (section 18.4). In an offline replay `human-model` paths (CDP-dispatched) and one real-browser example payload fired 0/25 (`m5/l6/README.md`).
* **Puzzle completion.** No human was served the puzzle, so completion rate and time are unknown.
* **Real Edge with enhanced security** and any JIT-less human (fix 24).

## 5. HTTP/3
### 5.1 Throughput A/B (T-063b)
Source: `docs/reports/final/T-063b.md`.
Request phase (302), 30 s plus 5 s warm-up, median of 3, 0 errors on the h3 arms. h3load ran in a Linux container; host CPU 8-35 % before start, run-to-run spread 10-20 %.
| Arm | req/s | p50 ms | p99 ms |
|---|---|---|---|
| capture on, 8 conn x 4 streams | 2033 | 14.3 | 38.6 |
| capture off, 8 x 4 | 2040 | 14.3 | 39.0 |
| capture on, 32 x 4 | 2352 | 49.8 | 134.9 |
| capture off, 32 x 4 | 2802 | 41.9 | 110.6 |
| HTTP/2 (k6), 32 VUs | 1565 | 16.7 | 62.4 |
| HTTP/2 (k6), 128 VUs | 1635 | 68.0 | 207 |

Capture is neutral at 8 x 4 and about 16 % fewer req/s at 32 x 4. The capture-on arm always ran first, so drift is not excluded; an interleaved re-measure is open (fix 6; if over 10 % holds, capture only the first Initial per new DCID). HTTP/3 here is not slower than HTTP/2 on this path; k6 used a different client and had 0.04-0.25 % connection errors, so the comparison is rough (fix 7: `host.docker.internal` EOF, unexplained).

### 5.2 Real browsers (T-064a)
* **No Alt-Svc upgrade** to HTTP/3 in Edge, Chrome or Firefox (8 chained requests each); the cause was not isolated (non-public root and/or the SPKI-pin flag).
* **Forced QUIC** to `https://127.0.0.1:8443` works in Edge and Chrome (8/8 each, decision `transport: h3`); with `localhost` it fails (UDP reset; IPv6 tried first, Docker publishes UDP on IPv4 only). Firefox: no HTTP/3.
* The `l1quic` collector ran on all 12 captured requests; no `l1.quic.*` signal fired (consistent with a matching profile). **The QUIC profile is not stored in the decision event**, so a real-browser QUIC profile cannot be reported (fix 20; proposal: store the profile hash).

## 6. Model
Sources: `docs/reports/m5/model/report.md`, `docs/reports/final/T-064b.md`.
Version `20261208-1623-b177a8d`: 3089 labelled rows (bot 2535, human 554), 88 features, 150 trees, depth 5. Chronological split train 2162 / calibration 309 / test 618 (test: bot 215, human 403). Test metrics: ROC-AUC 0.861 (rule score 0.737), PR-AUC 0.857, bot recall at 1 % human FP 72.1 % (rule score 21.9 %), ECE 0.607. At the balanced challenge threshold the human FP is 100 % (rule score 11.9 %). Golden parity passes (max |onnx - xgb| 1.7e-7 on 611 rows).

**`deployable = false`** (rule: human FP at the balanced challenge threshold at most 1 %). Cause: the chronological split put 151 humans in train, 0 in calibration and 403 in test, so the calibration is degenerate (the 0.9-1.0 bin predicts 0.996, observes 0.379), not weak signals. **Not activated, no shadow mode.** No model has ever been active in any matrix. It needs a split grouped by run or by interleaved time blocks, then a retrain (fix 26).

## 7. Deployment and CI
* **Helm and Terraform values** (fix 2): Helm `edgeHsts`, `quicCapture`, `escalateInteractive`, `secrets.captchaKey` (32 or more characters; empty means CAPTCHA providers cannot be configured); Terraform `captcha_key`. See `docs/deploy.md`.
* **Not run**: Helm on kind (tools not installed; the tool download and Docker run were denied by the permission system), `actionlint` and `shellcheck` (same). **GitHub CI was not run, by the user's choice.** The chart has still never been installed on a real cluster; M4's Helm lint and kubeconform results stand but were not repeated for the changed chart (fix 9, open: user decision).
* **Release export**: fix lists are included in the export (`.gitattributes` `-export-ignore`), so fix-list numbers in reports resolve.
* **HSTS** was not observed behind real TLS in this evidence; the dev edge sends none, as specified (section 2). Use `AB_EDGE_HSTS` only behind real TLS.
* **Housekeeping**: harness API keys revoked and `.env` restored byte-identical after each run. The 62 orphan `tmc*`/`tmw*` test links in the demo org remain (fix 21, user decision; a cleanup script was denied by the permission system).

## 8. Fix-list outcomes, limitations, next steps
### 8.1 Fix-list outcomes (`docs/tasks/M5-fixlist.md`, 28 items)
* **Done (7):** 1 (escalation also covers an ambiguous CHALLENGE), 2 (Helm/Terraform plumbing), 3 (h3load on Windows), 4 (API CAPTCHA provider-change rule), 17 (dashboard hook order), 18 (Firefox gate), 19 (harness flag/device clearing).
* **Rule or decision recorded (3):** 16 (every run report lists its exact commands), 27 (calibration: `AB_ESCALATE_INTERACTIVE` default stays 1; `l6.pointer.synthetic` 1.5 and the `linear` widening unchanged; no weight changes, catalogue unchanged), 14 (contract proposal).
* **Open, evidence recorded (6):** 6 (capture cost, re-measure interleaved), 10 (bezier/replay), 11 (`beacon_forgery`), 13 (PoW p95 and Edge), 22 (Edge enhanced security), 25 (headed stealth passes).
* **Open, needs a decision or later work (12):** 5 (CAPTCHA error alert, M6), 7, 8, 9 (user decision), 12, 15 (CAPTCHA page has no L6 module), 20, 21 (user decision), 23, 24, 26, 28 (an `AB_CAPTCHA_KEY` mismatch silently falls back to the built-in puzzle, no log).

Calibration (27): the L6 rules had 0 human hits but no human pointer data, so the evidence for them is weak.

### 8.2 Known limitations
* No real human pointer data, no puzzle completion data, no real Edge enhanced-security test.
* Escalation rests on one timing probe (section 3.4); no model is active.
* reCAPTCHA v3 untested against the real endpoint; CAPTCHA farms and provider outages are not covered.
* HTTP/3: no Alt-Svc upgrade in real browsers with the dev CA; QUIC profile not stored; capture cost not settled; no mobile.
* One machine, Docker NAT, headless matrix bots: absolute numbers are not capacity or production claims.
* Helm on kind, `actionlint`, `shellcheck` and GitHub CI never run.

### 8.3 Recommended next steps (M6)
1. Collect real human pointer input (recorded traces or a manual session) and a real Edge with enhanced security; measure puzzle completion; then decide the L6 weights and a longer PoW budget or a `l3.wasm.anomaly` exemption for JIT-less profiles (fixes 23, 24, 22).
2. A second, human-safe escalation evidence for headed stealth bots (fix 25); weight a failed crawler verification (fix 12); `beacon_forgery` (fix 11).
3. Retrain the model on time-mixed or run-grouped splits with the new human labels; run it in shadow first (fix 26).
4. Add the CAPTCHA error-rate alert (fix 5); store the QUIC profile hash in the event (fix 20); re-measure the capture cost interleaved (fix 6).
5. When the user permits: install the chart on kind, run `actionlint` and `shellcheck`, run the first GitHub CI (fix 9); delete the orphan links (fix 21).
