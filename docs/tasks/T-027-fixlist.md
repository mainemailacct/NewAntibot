# M2 integration fix list (input for T-027)

1. **T-022 collect: Redis read error ⇒ decoy.** A transient Redis error (not a missing/consumed snapshot) on `/__ab/s/collect` must degrade instead of decoying a possibly-human visitor: rebuild what is possible from the ticket (link via `lid`), run the sensor phase with empty `Prior`, `Degraded: ["sensor-snapshot"]`, §6.2 degradation rules apply. Missing/consumed snapshot stays `invalid` (replay protection).
2. **T-022 collect latency**: `BenchmarkCollect` 3.3 ms/op with miniredis + stub engine; one test run p99 54 ms. Re-measure with real Redis and the real engine on a quiet machine (target p99 < 50 ms); profile if missed.
3. **T-022 prior signals** are rebuilt from `Decision.Contributions` (zero-point signals and evidence dropped). Acceptable for scoring; check that sensor-phase `Features` (ML vector) still contain phase-1 feature values — if not, carry the phase-1 `Features` map in the snapshot and merge it.
4. **Wiring (from T-022)**: devhist adapter → `server.Options.Observer`; register `l2session`, `l3browser`, `l4device`, `l4history`, `l5consistency` in `wire.Build`/`Run`; real sensor bundle in `AB_SENSOR_DIR` (Dockerfile stage builds it); `AB_FP_HASH_KEY` in `.env` (bootstrap appends it).
5. **T-020 note**: `l7.token.clearance` is mirrored by hand in the signal catalogue — add a test in the edge that its Def equals the catalogue entry.
6. **T-022**: a missing sensor bundle marks `Degraded: ["sensor"]` on every request event — fine for dev; make sure the production image always contains the bundle (build fails if the sensor build fails).
7. **Device-hash completeness (§15.5 rule added after T-021)**: `signal.DeviceHash` / the edge must return `""` unless `canvas.h`, `webgl.renderer` and `fonts.h` are present; update the device-hash vectors and tests accordingly.
8. **Sensor budget (T-021)**: collection `dur` exceeded 250 ms on the loaded machine (Chromium headed cold 642 ms); synchronous probes can overrun the deadline. Re-measure on a quiet machine with the real edge; decide 250 vs 400 ms budget with data (FP vs completeness trade-off), and check the page→redirect p50 < 500 ms NFR.
9. **WebRTC (T-021)**: gathering took 250–650 ms on this host, so real-flow payloads mostly report `webrtc.done:false` — measure with the edge's own STUN; if still too slow, start WebRTC first and report it in a late beacon or accept partial coverage (document).
10. **Playwright WebKit artifacts (T-021)**: iframe `screen` mismatch (viewport emulation) and `platform: Win32` with a Mac UA are automation artifacts — fine to flag, but confirm real Safari (Apple-device check, fix-list 11 from M1) shows neither.
11. **devhist risk flag (T-023a)**: `DeviceObserver.Observe` carries no risk, so the "bot with Risk ≥ 90 ⇒ flagged" rule needs `devhist.ObserveRisk`; extend the edge's observer call (contract-compatible: add an optional `RiskObserver` interface the adapter implements) or accept the 3-bot-verdicts rule. Decide and document.
12. **Low-entropy device hashes (T-023a)**: iPhones/Macs of the same model produce near-identical device hashes across different people. `l4.device.good_history` (trust) must not be inherited by a bot that reproduces a common iPhone/Mac fingerprint: disable or cap the trust signal for low-entropy hashes (e.g. iOS/macOS Safari, or hashes seen from > N distinct IP /24s in 24 h). Calibrate with the matrix.
13. **`hdays` approximation (T-023a)**: "human on ≥ 2 days" uses first/last observation dates; acceptable for M2, revisit with ML in M3.
14. **`l5.tls.sensor_mismatch` coverage (T-023b)**: browser-family classification relies on the few exact JA4 entries in `tlsfp/profiles.json`; otherwise it falls back to a weak JA4_a shape comparison. Extend the TLS profile DB with current Chrome/Edge/Firefox/Safari JA4s captured in the matrix run (and the Apple-device capture).
15. **Highest human risk 35 (T-023b)**: a VPN split-tunnel user on a GPU-less/VM machine reaches risk 35 in the sensor phase — above the strict Challenge threshold (30); in M2 the sensor-phase CHALLENGE fails open, so no FP, but record it in the M2 report and revisit when M3 adds PoW escalation.
16. **Decision log query speed (T-024b)**: 50-row page over 30 days takes ~3 s on 10M events (overview/rollups are fast). Acceptable for M2; record in the M2 report and schedule an index/projection or a request_id-keyed table for M4 performance work.
17. **Rollup edge case (T-024b)**: rollup `unresolved` can be off by one request whose sensor event lands in the next hour; raw path exact. Document in the M2 report.
18. **Flaky TOTP replay test (T-024a, seen by T-024b)**: `api/test/totp.test.ts` "refuses a replayed time step" computes codes with wall-clock `totpAt(secret, 0)`; crossing a 30 s boundary after enrolment turns the "replay" into a fresh step → 200. Implementation is correct (atomic matched-step check). Make the test deterministic (inject `nowMs`/fake timers).

---
## Status after T-027a (Go-side integration)

| # | Status | Evidence |
|---|---|---|
| 1 | **closed** | `edge/internal/server` `TestCollectSnapshotReadErrorDegrades` (low-risk, near-challenge), `TestCollectSnapshotMissingStaysInvalid`. A non-`redis.Nil` GETDEL error rebuilds from the ticket + link, empty `Prior`, `Degraded` gets `sensor-snapshot`, 6.2 fail-safe via `engine.EffectiveThresholds`; the sensor phase fails open on CHALLENGE (verdict `unknown`). The query string lives in the lost snapshot and is not forwarded in that case. |
| 2 | open (T-027c) | needs a quiet machine; see `docs/reports/m2/integration-notes.md` for the busy-host numbers |
| 3 | **closed** | `TestCollectFeaturesCarryPhase1Values`: the snapshot carries the non-zero phase-1 `Features` (`contract.SensorSnapshot.Features`, additive optional field) and the edge merges them (max) into the sensor-phase decision. Zero-point and disabled signals were the ones lost with the Prior replay. |
| 4 | **closed** | `wire.Build` registers l2session, l3browser, l4device, l4history, l5consistency (`TestBuildRegistersAllCollectors`, which also checks every wired Def against `contracts/signal-catalog.json`); `devhist.Adapter` is `server.Options.Observer`; the edge image bundles the sensor; `AB_FP_HASH_KEY` is generated by bootstrap. |
| 5 | **closed** | `edge/internal/wire` `TestClearanceDefEqualsCatalogue` |
| 6 | **closed** | `edge/Dockerfile` sensor stage runs `npm ci` + `npm run build` + manifest/file/SRI assertions with `set -e`; the image build fails when the sensor build fails (verified: a failing `generate` step broke the bootstrap build). The bare binary without `AB_SENSOR_DIR` keeps the degraded M1 fallback. |
| 7 | **closed** | `signal.DeviceHash` returns `""` unless `canvas.h`, `webgl.renderer`, `fonts.h` are present (`signal.DeviceComplete`); vectors carry `complete`; tests `TestDeviceHashVectors`, `TestCollectPartialFingerprintHasNoDeviceHash`. |
| 8 | open (T-027c) | first data in the integration notes: on this host the 250 ms budget yields an incomplete payload (no `fonts.h`, so no device hash) in most real flows; see "budget" there |
| 9 | partly measured | edge STUN: srflx 16-29 ms after a warm first `RTCPeerConnection`, `complete` 130 ms; the first `RTCPeerConnection` of a cold browser process costs 2.6-4.5 s on this host and blocks the main thread (sensor change proposed, not made: `sensor/**` is not T-027a's) |
| 10 | open | needs a real Safari (Apple-device check) |
| 11 | **closed (implemented)** | optional `server.RiskObserver`; `devhist.Adapter.ObserveRisk` implements it, so bot + Risk >= 90 flags the device (`TestCollectRiskObserverGetsRisk`, `TestAdapterObserveRiskFlagsHighRiskBot`). |
| 12 | **closed** | `l4history`: `l4.device.good_history` is withheld for iOS/macOS/Safari hashes and for hashes seen from more than `GoodMaxIPs` (3) distinct networks in 24 h (`TestGoodHistoryNotInheritedByLowEntropyOrRoamingHashes`). |
| 13 | accepted | unchanged |
| 14 | **closed** | see `decision/fingerprint/tlsfp/profiles.json` source notes and the `l5` tests |
| 15 | recorded | see the integration notes |


---
## Annotations after T-027b (detection fixes before the final matrix)

| # | Status | Note |
|---|---|---|
| 8 | **decided (T-027b)** | sensor hard cap 350 ms; collection ends when every essential probe settled (optional probes: 40 ms grace); heavy device-hash probes start before audio/hw/iframe; fonts measured in one layout pass; see `docs/reports/m2/integration-notes.md` "T-027b fixes" for the timing table. T-027c re-checks on a quiet machine. |
| 9 | **closed (policy)** | WebRTC is adaptive: the edge sends the STUN url only when phase-1 risk >= the link's Challenge threshold; `webrtc` starts first, reports the srflx IP as soon as it arrives and never waits beyond the budget. Normal low-risk visitors never create an `RTCPeerConnection`. |
| 15 | unchanged | |
| new | closed | CPU-only collectors run inline without timeout (`signal.InlineCollector`), sensor-phase I/O timeout `AB_DECISION_SENSOR_TIMEOUT_MS` (50): no fail-open for a webdriver bot under load. |
| new | closed | `l3.auto.cdp`: the old probe fired in every current Chromium; replaced by a console-serialisation cost ratio. `l3.headless.artifacts` needs 2 independent artefacts. |
| new | closed | `l2.headers.order_mismatch`: Chromium redirect-hop header order modelled (`h2_redirect`). |
| new | closed | `ab:ip:flagged`: no flag for mobile / private / CGNAT, residential/other needs 2 distinct bot devices or UA families (24 h, conf 0.5); datacenter / hosting unchanged. |
| new | closed | JS-disabled Chromium (no client hints): `l2.ch.inconsistent` half score when Sec-Fetch is complete. |


---
## Final status after T-027c (M2 closing run, 2026-11-28; details in `docs/reports/m2-report.md`)

| # | Status | Evidence / decision |
|---|---|---|
| 1, 3, 4, 5, 6, 7, 11, 12, 14 | closed | unchanged (T-027a) |
| 2 | **closed** | real Redis + real engine, quiet host: server `ab_sensor_collect_seconds` p99 <= 5 ms (1 connection) / <= 10 ms (4 connections), mean 1.4-2.3 ms (`docs/reports/m2/perf/k6-sensor-summary.txt`). k6's Go client adds a ~40-48 ms Nagle/delayed-ACK step to ~10 % of POSTs, which is why k6 shows p99 <= 100 ms (a client artefact; the one-segment client in `testing/harness/perf/collect-latency.ts` does not show it). `BenchmarkCollect` needs no profiling. |
| 8 | **decided: keep the 350 ms cap (data: caps 250/350/600, n=20 cold + 20 warm each)** | report section 6: cold device hash complete 15 % / 5 % / 90 %, cold p50 452 / 592 / 769 ms, warm p50 369 / 470 / 351 ms; 600 ms buys the cold hash for +180 ms on the visits that gain least. Cap only matters for slow/stalled devices because collection ends when the essential probes settle. Fix made: critical L3 probes now start first, back to back, so a stalled main thread (cold `RTCPeerConnection`, 0.4-2.9 s) can no longer cost the whole L3 verdict (`sensor/src/collect.ts`, `Probe.critical`). |
| 9 | closed (policy, measured) | edge STUN srflx 6-8 ms after a warm first `RTCPeerConnection` (2026-11-29, 5 launches); a cold first one stalls the main thread 0.46-2.3 s on this host (2.6-4.5 s earlier under load) (adaptive STUN: only for phase-1 risk >= Challenge). |
| 10 | open (Apple check; headless WebKit artefacts re-confirmed in `matrix-bots-after-fix`: webkit 5/5 strict+balanced via `webdriver`/`l5.platform.impossible`) | WebKit artefacts (`platform: Win32` with a Mac UA -> `l5.platform.impossible`; iframe `screen` mismatch; `l2.h2.fingerprint_mismatch`) recorded in the matrix (`playwright-webkit-headless`); real Safari still to be confirmed with `docs/reports/m2/apple-check.md`. |
| 13 | accepted | unchanged |
| 15 | recorded (not reproduced) | the highest sensor-phase human risk in 927 non-JS-disabled human runs on resi/mobile/datacenter IPs was 9.7 (balanced) - the 35 case (VPN split tunnel on a GPU-less VM) was not reproducible on this host; sensor-phase CHALLENGE still fails open until M3 PoW. |
| 16 | documented | decision-log page over 30 days on 10 M events ~3 s; M4 performance work (projection / request_id keyed table). |
| 17 | documented | rollup `unresolved` can be off by one request whose sensor event falls into the next hour; raw path exact. |
| 18 | **closed** | `api/test/totp.test.ts` pins `Date.now` to the middle of a TOTP step for the replay test (deterministic). |
| new | closed | `sensor`: critical probes first (above). `testing/harness`: `AB_HARNESS_SPKI` (SPKI pin instead of `--ignore-certificate-errors` for Chromium), `AB_HARNESS_ORG_ID` + `post-labels.mjs` (ground-truth labels through a `labels:harness` key), `perf/k6-sensor.js`, `perf/collect-latency.ts`, `perf/perf-sensor-link.mjs`, `scripts/e2e-demo-m2.mjs`. |
