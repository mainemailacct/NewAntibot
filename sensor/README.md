# sensor - browser sensor (M2 T-021, M3 T-031)

Zero-dependency TypeScript sensor that runs on the edge's neutral sensor page (architecture 15.3-15.4). M3 (T-031) adds
the behaviour module (`l6`), the device key (`key`), the landing beacon and a critical-path schedule that puts the
device-hash probes first (see "Critical path"). It collects Layer 3 (automation / headless / tampering), Layer 4 (device / graphics / hardware) and Layer 5
(consistency) raw data within a hard 250 ms budget, encrypts it (AES-256-GCM, WebCrypto) and POSTs it to
`/__ab/s/collect`, then follows the edge's `{"u": "<url>"}` answer with `location.replace`. Every probe is
documented in [PROBES.md](PROBES.md) (privacy disclosure basis).

## Layout
```
src/main.ts        IIFE entry: reads <script id="ab-boot">, starts the flow, never throws to the page
src/run.ts         collect -> shape -> envelope -> POST (retry once) -> redirect | /__ab/s/nojs?t=..&e=1
src/collect.ts     probe runner: per-probe isolation + timeout, one hard deadline, partial results
src/shape.ts       payload sanitiser (schema limits, 32 KB cap since M3)
src/envelope.ts    bootstrap/ticket parsing, AES-256-GCM envelope, enc:"none" fallback
src/probes/        l3.ts (automation), l4.ts (device), l5.ts (consistency), fontlist.ts, index.ts (start order, key probe)
src/behavior/      recorder.ts (DOM-free streaming aggregates = the `l6` object), index.ts (`startBehavior`: passive listeners)
src/key.ts         device key: IndexedDB `ab`/`k`, non-extractable ECDSA P-256, signature over "ab-key-1|"+tid, 50 ms budget
src/poly/          polymorphic sensor: sha256.ts (pure JS), canon.ts (canonical payload JSON), vm.ts (stack bytecode VM), rename.ts (per-variant field names), index.ts (`applyVariant`)
src/challenge/     PoW / puzzle client: main.ts (page entry), pow.ts (worker + main-thread fallback), worker.ts (WASM kernels), kernel.ts + argon.ts (pure-JS kernels), puzzle.ts
wasm/pow.ts        AssemblyScript SHA-256 and Argon2id PoW kernels (compiled by scripts/build-wasm.mjs, inlined into the worker)
src/beacon/        landing beacon: `main.ts` (IIFE entry) + `collect.ts` -> separate bundle dist/beacon.<buildId>.js
scripts/build.mjs  esbuild IIFE (ES2019) -> javascript-obfuscator (random seed) -> dist/sensor.<id>.js; the beacon is esbuild-only
                   -> dist/beacon.<id>.js; dist/manifest.json (schemaVersion 2, `beacon {file, sri}`)
test/unit          vitest: hashing, deadline/isolation/hash extension, shaping, envelope vectors, schema, build, behaviour (synthetic streams), key vectors, beacon
test/browser       Playwright (Chromium/Firefox/WebKit, headless; headed only with SENSOR_HEADED=1) against a local edge stand-in:
                   sensor flow, behaviour (CDP input), device key, beacon (cross-origin landing page, strict CSP), fonts parity + worker CSP, perf (opt-in)
test/fixtures      decoded payloads per engine/mode (*.json = real 250 ms flow, *.full.json = 4 s deadline)
```
Contract imports are **types only** (`@antibot/contracts`); nothing from it is bundled.

## Critical path (T-031)
Why: the M2 matrix (report 4.3) found device-hash completeness (`canvas.h` + `webgl.renderer` + `fonts.h` all present) in only 7 % of human payloads, a cold page->redirect p50 of 638 ms and a cold first `RTCPeerConnection` that stalls the main thread for seconds. Measured first (`test/browser/perf.browser.test.ts`, the `perf` object of every payload), then fixed:

* **What the time is.** On a fresh renderer (every new site / context) the first text layout pays a one-off cold text-stack cost of about 100-250 ms (Chromium: 180-290 ms for the first canvas text render on the loaded dev host) that is *independent of the method*: DOM spans, canvas `measureText` and canvas `fillText` all pay it once, whichever probe renders text first. Each installed font then costs 5-10 ms on first use (17 of the 46 are installed on this host, `Segoe UI Emoji` 26 ms), a cold WebGL context 10-300 ms, `Intl` (ICU) 25-50 ms on first use. Rendering the canvas twice (noise check) costs about 1 ms; PNG encoding 1-30 ms. These costs are the browser's, so the schedule, not micro-optimisation, decides what finishes.
* **Schedule** (`probes/index.ts`, `collect.ts`): 1. verdict-critical L3 probes (`critical`, back to back before any yield), 2. asynchronous kick-offs that only wait on other processes (rtt, webgpu, headless, wasm) and the device key (`early`), 3. cheap synchronous probes (screen, mq, l5basic, tz, iframe), 4. the key `gate` (the collection waits at most 50 ms for the IndexedDB chain, typically 5-35 ms warm), 5. **the device-hash probes** (`hash`: webgl, canvas, fonts), 6. optional hw/audio, 7. `webrtc` last (`late`: only when 100 ms of the budget is left; it was first).
* **Hash probes may outlive the cap.** `DEADLINE_MS = 350` stays the cap for everything else, but a `hash` probe may still be *started* and finished until `HASH_DEADLINE_MS = 520` after the start (collection time only grows when the trio is not in by 350 ms; fast devices still finish as soon as every essential probe settled). Results of non-hash probes arriving after 350 ms are dropped as before.
* **Cheaper, equal-result probes.** Fonts are detected with canvas `measureText` (one 2D context, 92 width calls, no DOM nodes / layout) instead of 94 spans; the found set is identical to the DOM method in Chromium, Firefox and WebKit (test "font detection parity", so `fonts.h` of the same device is unchanged versus M2), DOM spans remain the fallback. `audio` is `optional` (not part of completeness). The first `Intl` call moved out of `l5basic` into `tz`.
* **OffscreenCanvas in a worker is not possible under the sensor-page CSP** (measured in all three engines, `WORKER-CSP` lines of `fonts.browser.test.ts`): `worker-src` falls back to `script-src 'nonce-...' 'wasm-unsafe-eval'`, which blocks blob:, data: and same-origin worker scripts. With `worker-src blob: 'self'` blob and same-origin workers start in Chromium, Firefox and WebKit (data: stays blocked; Playwright's WebKit has no `OffscreenCanvas`). *Proposed contract change* (edge `sensorCsp`, architecture 15.4): add `worker-src blob:`. Not implemented in the sensor because the cold text-stack and font-file costs above are paid per thread/process, not removed by a worker, and a worker canvas does not necessarily hash like the main-thread canvas (`canvas.h` would then differ per CSP); worth a separate measurement before using it.
* **WebRTC**: only with a STUN url (ambiguous visitors), started after every other probe and only with >= 100 ms of budget left (`webrtc:skipped` otherwise); collection never waits past the cap for it.

### Before / after (headless, same host, interleaved A/B; `SENSOR_PERF=1 SENSOR_PERF_BASE=<M2 tree> npx vitest run test/browser/perf.browser.test.ts`)
Conditions: Windows 11, 8 logical cores, **host CPU 40-100 % busy with other workers and the user's applications** (so absolute numbers are pessimistic and noisy), headless Playwright engines, each visit a fresh context (= fresh renderer: cold text stack), "cold" = fresh browser process, completeness = `canvas.h` + `webgl.renderer` + `fonts.h` all present. "before" = the M2 tree (commit 8abc676), "after" = this task; visits alternate between the two.

**Run A (the reported run: `SENSOR_PERF_RUNS=20 SENSOR_PERF_COLD=4`, host CPU 40-100 % from other workers)**

| Engine | | completeness warm / cold | `dur` p50 / p90 warm (ms) | page->POST p50 / p90 warm (ms) | cold `dur` / page->POST p50 (ms) |
|---|---|---|---|---|---|
| chromium | before | 100 % / 75 % | 343 / 355 | 407 / 423 | 369 / 439 |
| chromium | after | 100 % / 100 % | 376 / 392 | 438 / 458 | 444 / 518 |
| firefox | before | 80 % / 25 % | 352 / 389 | 495 / 568 | 532 / 1169 |
| firefox | after | 100 % / 100 % | 362 / 473 | 501 / 832 | 715 / 1298 |
| webkit | before | 100 % / 100 % | 175 / 207 | 246 / 309 | 382 / 465 |
| webkit | after | 95 % / 100 % | 229 / 303 | 291 / 378 | 337 / 480 |

**Run B (earlier, heavier host load, `RUNS=15`)**

| Engine | | completeness warm / cold | `dur` p50 / p90 warm (ms) | page->POST p50 / p90 warm (ms) | cold `dur` / page->POST p50 (ms) |
|---|---|---|---|---|---|
| chromium | before | 67 % / 25 % | 564 / 666 | 683 / 766 | 465 / 591 |
| chromium | after | 100 % / 100 % | 669 / 1034 | 792 / 1178 | 553 / 692 |
| firefox | before | 40 % / 0 % | 394 / 714 | 549 / 886 | 565 / 3690 |
| firefox | after | 60 % / 0 % | 603 / 906 | 818 / 1241 | 1122 / 4845 |
| webkit | before | 60 % / 0 % | 367 / 528 | 461 / 1174 | 520 / 875 |
| webkit | after | 60 % / 0 % | 517 / 1027 | 675 / 1916 | 629 / 1147 |

Per-probe median ms (Run A, warm context = fresh renderer; start -> settle, so asynchronous probes include queueing; before -> after):

| probe | Chromium | Firefox | WebKit |
|---|---|---|---|
| webdriver | 1 -> 1 | 5 -> 6 | 1 -> 0 |
| autoGlobals | 2 -> 2 | 3 -> 3 | 1 -> 2 |
| cdp | 48 -> 51 | 13 -> 17 | 25 -> 21 |
| nativeTamper | 3 -> 3 | 3 -> 5 | 2 -> 2 |
| rtt | 279 -> 84 | 242 -> 236 | 139 -> 79 |
| webgpu | 115 -> 73 | 3 -> 3 | 2 -> 2 |
| headless | 40 -> 40 | 187 -> 223 | 60 -> 44 |
| wasm | 40 -> 39 | 188 -> 218 | 59 -> 46 |
| screen | 0 -> 0 | 0 -> 0 | 2 -> 2 |
| mq | 1 -> 1 | 0 -> 0 | 1 -> 0 |
| l5basic | 33 -> 0 | 51 -> 5 | 5 -> 1 |
| tz | - -> 33 | - -> 47 | - -> 4 |
| iframe | 22 -> 30 | 16 -> 151 | 20 -> 21 |
| key | - -> 140 | - -> 274 | - -> 221 |
| webgl | 14 -> 13 | 123 -> 11 | 9 -> 8 |
| canvas | 56 -> 55 | 26 -> 25 | 29 -> 28 |
| fonts | 158 -> 161 | 34 -> 34 | 41 -> 35 |
| hw | 4 -> 6 | 126 -> - | 21 -> 1 |
| audio | 15 -> 7 | 34 -> 10 | 23 -> 1 |
| webrtc | 0 -> 0 | 1 -> 1 | 1 -> 0 |


Reading: completeness rises (Chromium cold 75 -> 100 %, Firefox warm 80 -> 100 %, cold 25 -> 100 %; under heavier load Chromium warm 67 -> 100 %) and the L3 `iframe` probe, which M2 skipped in 14 of 20 warm Chromium runs, now always runs; the price is the extra work that is now actually done (+30-50 ms median `dur` in Chromium/WebKit, the key gate in Firefox/WebKit where IndexedDB takes ~50 ms+). The page->redirect p50 < 500 ms target is **not demonstrated here** (Chromium headless warm 438 ms, cold 518 ms with a cold browser process on a loaded host); the honest measurement is a normally launched Edge/Chrome on a quiet machine: see "Headed runs needed" in the task report (`testing/harness/src/scripts/m2-timing.mjs`). `DEADLINE_MS`/`HASH_DEADLINE_MS` are the two knobs (350 / 520 ms).


## Behaviour module (`l6`, architecture 16.2)
`startBehavior(opts?) -> { snapshot(): Behavior; stop(): void }` (`src/behavior/index.ts`) attaches passive capture-phase listeners (pointer or mouse + touch, click, key, wheel, scroll, devicemotion; blur/visibility/pointer-out only reset the pointer reference) and reduces every event to numbers on the spot; `createRecorder()` (`recorder.ts`) is the DOM-free core (unit-tested with synthetic streams). It is used by the sensor (`run.ts`: started at the beginning of the collection, `l6` attached when it ends), is meant for the challenge pages (T-033) and is the beacon's recorder. Bounded memory: streaming (Welford) statistics, at most 160 recent points per stroke, 10 click entries, 16 type names, counters capped at 100000; `maxMs` stops recording. Aggregates only: never coordinates, key values (a 16-bit hash of `KeyboardEvent.code` pairs press and release in memory; `key === "Backspace"|"Delete"` is read only to count corrections) or element text.

Definitions (all dimensionless unless noted): `pointer.straightness` = path-weighted chord/path over strokes (a stroke ends after a 120 ms gap or at a press); `speedCv`/`accelCv` = stdev/mean of segment speed / acceleration; `jerk` = mean |delta acceleration| / mean acceleration; `curvatureEntropy` = Shannon entropy (bits) of the turning angle clamped to +-0.5 rad in 12 bins (0 for a perfectly interpolated line, micro-jitter raises it); `overshoots` = aim strokes that passed the press point and returned; `teleports` = mouse jumps >= 150 px between consecutive events (>= 150 px between the last position and a press; never for touch; the reference resets when the pointer leaves / the window blurs); `idleMs` = sum of gaps >= 100 ms between pointer moves; `coalesced` = mean `getCoalescedEvents().length` over the first 256 moves (**0 = API absent or an empty list**; see table); `clicks.centerDist` = distance of the click from the target centre / half its diagonal (only for clicks with coordinates: keyboard / `el.click()` clicks have none); `seq.violations` = a click without a preceding release, a release without a press, a second press without a release, a key release with no press after a press was seen (a release that continues a press from the previous page is *not* a violation); `scroll.deltaCv` = CV of |wheel deltaY|, `inertial` = a run of >= 4 decaying wheel deltas <= 60 ms apart; `motion.noise` = stdev of the acceleration magnitude (Firefox desktop fires one `devicemotion` with zeros: `available: true, samples: 1, noise: 0`, so T-034 must not read `motion.static` on desktop UAs). **Scripted events** (`isTrusted = false`, including `dispatchEvent` of mouse/pointer/touch/key events and `el.click()`) are counted in `events.untrusted` and never aggregated; `seq` is computed over trusted events only. `firstType` ignores `scroll`/`devicemotion`.

### CDP / protocol-driven input as seen by the module (measured, T-034 uses it for thresholds)
Playwright 1.65 `page.mouse` / `keyboard` / `touchscreen`, headless Chromium, Firefox and WebKit on Windows (`test/browser/behavior.browser.test.ts`, `BEHAVIOR` log lines):

| Measurement (Playwright input) | Chromium | Firefox | WebKit |
|---|---|---|---|
| `isTrusted` of `page.mouse`/`keyboard`/`touchscreen` events | 38/38 trusted, 0 untrusted | 39/39 trusted, 0 untrusted | 38/38 trusted, 0 untrusted |
| `mouse.move(x,y,{steps:30})` + click: `straightness` | 1 | 1 | 1 |
|    `speedCv` / `accelCv` / `jerk` | 0.99 / 2.56 / 1.47 | 0.91 / 2.53 / 1.71 | 0.63 / 2.02 / 0.72 |
|    `curvatureEntropy` (bits) | 0.9 | 0.9 | 0.93 |
|    `coalesced` (mean `getCoalescedEvents().length`) | 0 | 0 | 0 |
|    `teleports`, `overshoots` | 0, 0 | 0, 0 | 0, 0 |
|    `seq.ok`, first type | true, pointermove | true, pointermove | true, pointermove |
|    `clicks.centerDist` (aimed at the centre) | [0,0] | [0,0] | [0,0] |
|    `clicks.dwellMs` (down+up / `click()`) | [24.9,0.2] | [196,12] | [9,0] |
|    `motion` (devicemotion) | none (samples 0, noise 0) | fired (samples 1, noise 0) | none (samples 0, noise 0) |
| `mouse.move(x,y)` without steps (3 jumps + click): `teleports` | 2 | 3 | 2 |
|    `pointer.n`, `seq.ok`, `centerDist` | 4, true, [0] | 4, true, [0] | 4, true, [0] |
| `keyboard.type(.., {delay:25})` + Backspace: `keys.n`, `dwellCv`, `flightCv` | 12, 0.44, 0.35 | 12, 0.34, 0.19 | 12, 0.28, 0.15 |
|    `corrections`, `seq.ok` | 1, true | 1, true | 1, true |
| `mouse.wheel(0,100)` x5: `scroll.n`, `deltaCv`, `inertial` | 5, 0, false | 5, 0, false | 5, 0, false |
| `dispatchEvent`/`el.click()`: trusted / untrusted, aggregated clicks | 0 / 13, 0 | 1 / 13, 0 | 0 / 13, 0 |
| `touchscreen.tap` x3 (hasTouch): events, `touch.n`, `radiusVar`, `forceVar`, `teleports` | 9/9 trusted, 3, 0, 0, 0 | not supported | 8/8 trusted, 3, 0, 0, 0 |


Notes for T-034: CDP/protocol input is fully *trusted* (`isTrusted`), so `l6.events.untrusted` only catches script-dispatched events; its tells are a perfectly straight path (`straightness` 1, entropy ~0.9 from integer rounding only), `coalesced` 0 (an empty coalesced list; real Chromium mouse input reports >= 1; Firefox/WebKit report 0 for everything, so use it for Chromium UAs only), click exactly at the centre (`centerDist` 0), zero press duration for `click()`, jumps without `steps` (`teleports`), uniform wheel deltas (`deltaCv` 0), constant touch radius/force (0 variance). `speedCv` is high even for linear Playwright moves (event timing jitter), so it is not a discriminator on its own.

## Device key (`key.ts`, architecture 16.3)
IndexedDB database `ab`, store `k`, record `dk` = `{priv: CryptoKey (non-extractable ECDSA P-256, usages [sign]), jwk, kid}`; created once per profile and origin (`add` inside a read-write transaction, so a concurrent tab's key wins), the signature is over UTF-8 `"ab-key-1|" + tid` (P1363 r||s, 64 bytes, WebCrypto's native output), `kid` = first 22 chars of b64url(SHA-256(`{"crv":"P-256","kty":"EC","x":..,"y":..}`)) (RFC 7638; matches `contracts/test-vectors/device-key.json`). Payload `key {kid, jwk, sig}` is absent (neutral, never an error, no `err` entry) without IndexedDB / WebCrypto, in private modes that block IndexedDB, on any error, and when the chain does not finish within the 50 ms budget; a first-ever key generation that outlives the budget still completes and is stored, so the next visit has the key (observed: Chromium within the budget on the first visit; Firefox / WebKit headless on a loaded host from the second visit on). The chain starts before the critical probes (`early`) and the collection waits for it at the `gate` for at most 50 ms. Tests (Chromium, Firefox, WebKit): the key persists across loads in one context, a new context gets a new `kid`, signatures verify with the contract's `verifyKeySignature`/`keyStatus`, a signature is bound to its ticket, the stored private key reports `extractable: false` and `exportKey` rejects.

## Landing beacon (`src/beacon/`, architecture 16.6)
`dist/beacon.<buildId>.js` (manifest `beacon {file, sri}`; the edge serves it at `GET /__ab/b.js`). The operator adds one tag to their landing page: `<script async src="https://<edge host>/__ab/b.js" integrity="sha384-..." crossorigin="anonymous" data-param="ab_cid"></script>` (`data-param` optional, default `ab_cid`). Behaviour: reads the click id from `location.search` (nothing at all happens without a valid one: no listeners, no timers), records `l6` for at most 30 s or until `pagehide` / `visibilitychange: hidden`, then sends **exactly one** `navigator.sendBeacon(<script origin>/__ab/b/collect, JSON)` (`text/plain`, body `{v:1, cid, l6, nav:{views:1, dwellMs, visible}}`, typically 0.8 KB, never above 8 KB). No cookies are read or set by the script, nothing is stored (no IndexedDB), no globals are defined, the page is not modified; if `sendBeacon` refuses, one `keepalive` fetch with `credentials: "omit"` replaces it. Size: 10.3 KB raw / 4.4 KB gzip (limit 6 KB gzip).

CSP the operator must allow on the landing page: `script-src <edge origin>` (or a nonce on the tag; use the `integrity` hash from the manifest) and `connect-src <edge origin>` (sendBeacon is governed by `connect-src`). Nothing else: no inline script, style, image or worker. Verified in Chromium, Firefox and WebKit with a cross-origin landing page under `default-src 'none'; script-src <edge>; connect-src <edge>`: no `securitypolicyviolation` (Firefox's own favicon request aside), no console errors, no leaked global, no cookie, the beacon arrives on page leave with an `Origin` header (the edge compares its host with `destHost`) and validates against `contracts/schemas/beacon-payload.schema.json`.

## Polymorphic sensor (T-033, architecture 16.3)
`AB_SENSOR_VARIANTS` (default 64; build arg of `edge/Dockerfile`, env of `npm run build -w sensor`) variants are built per build. Each variant has
its own obfuscation seed, its own **field-name map** (every key path of the payload schema; `fieldName(seed, path)` = 5 base-36 characters of
`hash64(seed|path)`, unique among siblings, checked at build) and its own **VM program** with its own **opcode numbering**. `dist/variants/<id>.json`
(`{id, seed, map, program, perm}`) is **server-only**: the edge reads it, nothing serves it (the edge only serves files listed in the manifest).

Wire payload = `renameKeys({...payload, vm: {var, tok}})`; `vm.tok = b64url(VM(program, SHA-256(canonical(payload without vm)) || tid))[:22]`.
- **Canonical JSON** (`src/poly/canon.ts`, Go twin `variant.writeCanonical`): keys sorted by UTF-16 code units, no whitespace, numbers exactly as `JSON.stringify` writes them
  (the edge keeps the literal the sensor sent), strings with JSON.stringify escaping (`\"`, `\`, `\b \f \n \r \t`, other code points < 0x20 as `\u00xx` lowercase), unpaired surrogates
  become U+FFFD (what Go's decoder yields), arrays in order. `perf.probes` members (data-named timings) are neither renamed nor validated.
- **VM** (`src/poly/vm.ts`, Go twin `variant.RunVM`): 23 opcodes on uint32 words (stack <= 64, 16 registers, input = digest || tid ASCII, 16 output bytes, 200,000-step limit,
  every fault = invalid). The production program folds all 54 input bytes into 8 registers, runs 6-13 keyed mixing rounds in a loop and emits 16 bytes.
- **Parity**: `scripts/gen-vm-vectors.mjs` writes `edge/internal/variant/testdata/vm_vectors.json` (1,200 random programs x 3 inputs, half in a shuffled opcode numbering, plus
  canonical-JSON cases and a full renamed-payload flow). `test/unit/poly.test.ts` re-runs them in JS; `variant.TestVMParity`, `TestCanonicalMatchesJS`, `TestCheckFlow` in Go.
- The probe schedule is untouched: variants only change bundle constants (`__AB_V__` through esbuild `define`) and the obfuscator seed; the schedule tests in
  `test/unit/build.test.ts` (critical L3 probes first, back to back) keep guarding the probe order.

| build (this machine: 8 logical cores, 6 obfuscation threads, another worker running) | value |
|---|---|
| 64 variants + plain bundle + beacon + challenge + worker, total | 28.4 s (variants 25.5 s, WASM compile 0.9 s) |
| largest variant | 67,384 B raw / **26,018 B gzip** (smallest 65,026 B raw) |
| plain (non-polymorphic) sensor | 61,101 B raw / 24,919 B gzip (T-031: 54.3 KB / 22.3 KB; + VM, SHA-256, canonical JSON, rename) |
| challenge script | 17,612 B raw / 7,910 B gzip |
| PoW worker (9,274 B WASM inlined) | 18,936 B raw / 8,456 B gzip |
| beacon (unchanged) | 10,266 B raw / 4,385 B gzip |

The largest variant stays under 30 KB gzip (budget 35 KB). Two builds are never byte-identical (random seeds + marker); the variants of one build differ in field names,
program, opcode numbering and obfuscated structure (`build.test.ts`).

## Challenge client (T-033, architecture 16.3)
`dist/challenge.<buildId>.js` is the one script of the PoW **and** puzzle pages (the boot block decides); `dist/pow.<buildId>.worker.js` is the dedicated PoW worker.
- **PoW**: the worker (CSP `default-src 'none'; script-src 'self' 'wasm-unsafe-eval'`) instantiates the inlined WebAssembly kernel (`wasm/pow.ts`: SHA-256 with a precomputed
  message block; Argon2id t=1, m=1 MiB, p=1 with BLAKE2b) and searches in 65,536-hash batches (4 for Argon2id), posting progress. No Worker, a Worker that does not start within 4 s,
  or a worker error -> the **main-thread solver** (`kernel.ts`, pure JS because the page CSP has no `'wasm-unsafe-eval'`) in adaptive slices of about 12 ms. The Argon2id fallback is BigInt
  (`argon.ts`, roughly 0.3-0.6 s per hash; only reached with `AB_POW_ALG=argon2id` and no Workers). All kernels are checked against `contract.PowCheck` / `PowArgon2Digest`
  (`test/unit/pow-kernel.test.ts`, `wasm.test.ts`).
- Progress text in `#ab-status` ("Checking your browser... 40%", at most 4 updates per second; with `prefers-reduced-motion` in 25 % steps once per second; the page already disables
  its CSS animation for reduced motion). Behaviour capture (`startBehavior`) runs during the wait and is sent as `l6`; then `POST boot.v {v:1,t,n,ms,h,l6}` (retried once) and `location.replace(u)`.
- The `wsri` boot field is not enforced: browsers do not apply SRI to `new Worker(url)`, and fetch-then-blob would need `blob:` in `worker-src`.
- **Puzzle**: native `<input type=range>` (arrow keys work, Enter confirms, a hint is announced), the piece follows `input`, releasing the pointer submits `{v:1,t,x,ms,hp,l6}`. The drag
  trajectory reaches `l6.drag` through the behaviour module's capture-phase pointer listeners; the honeypot input is posted as `hp`. Piece/box geometry is applied through CSSOM
  (the page CSP blocks `style=` attributes; `edge/internal/challenge/page.go` no longer emits them).

PoW solve times (`node scripts/pow-bench.mjs`, headless engines, real worker + WASM, one fresh worker per solve, so the numbers include worker start and WASM instantiation):
| engine | solver | alg | bits | median ms |
|---|---|---|---|---|
| Chromium | worker + WASM | sha256 | 14 / 16 / 17 / 18 / 19 / 20 / 21 | 84 / 290 / 210 / 424 / 781 / 645 / 1491 |
| Chromium | worker + WASM | argon2id | 3 / 4 / 5 / 6 | 27 / 61 / 31 / 294 |
| Chromium | main-thread JS | sha256 | 14 / 16 / 17 / 18 / 19 | 37 / 74 / 134 / 363 / 1706 |
| Firefox | worker + WASM | sha256 | 14 / 16 / 17 / 18 / 19 / 20 / 21 | 86 / 373 / 211 / 206 / 1163 / 1223 / 4469 |
| Firefox | worker + WASM | argon2id | 3 / 4 / 5 / 6 | 73 / 244 / 466 / 415 |
| Firefox | main-thread JS | sha256 | 14 / 16 / 17 / 18 / 19 | 48 / 366 / 410 / 238 / 550 |
| WebKit | worker + WASM | sha256 | 14 / 16 / 17 / 18 / 19 / 20 | 56 / 207 / 146 / 183 / 1317 / 2226 |

Method and caveats: 9 solves per cell (4 for the main-thread solver, 5 for Argon2id), fresh random seed and fresh worker each time (start + WASM instantiation, about 30-60 ms, are included). The expected number of
hashes doubles per bit but a single solve is geometric, so medians of 9 are noisy and not monotonic. **CPU load**: Chromium and Firefox rows ran at 35-70 % total CPU (`Get-Counter '\Processor(_Total)\% Processor Time'`,
the user and another worker were active), the WebKit rows at about 94 % (7 samples, max 99.8 %), so the WebKit numbers are inflated; the WebKit run was stopped after 20 bits (21 bits, Argon2id and the main-thread
solver were not measured there; the E2E runs solve 12-14 bit PoWs in 49-99 ms client time in all three engines). Throughput under this load: about 0.4-0.5 MH/s per solver (SHA-256), **the WASM kernel is not faster
than the JS kernel** in these runs (an unrolled/SIMD kernel is future work).

Scaling assumption and the section 16.3 target (0.3-1.5 s on a median phone): a median phone core is taken as 2-4x slower than this loaded desktop core (about 0.15-0.25 MH/s). The default `AB_POW_SHA_BITS=17-21`
(131 k - 2.1 M expected hashes) then means roughly 0.5-0.9 s at 17 bits but 8-14 s at 21 bits, far above the target on a phone (and 2-5 s on this desktop). **Proposal: `AB_POW_SHA_BITS=16-19`** (65 k - 524 k hashes: about
0.3-0.5 s ... 2-3.5 s on a phone, 0.15-1.3 s on this desktop); to be confirmed on real phones before it changes (headed/real-device runs).

## Build
`npm run build -w sensor` (`AB_SENSOR_VARIANTS=n`, default 64; `AB_SENSOR_OUT=dir`) -> `sensor/dist/sensor.<buildId>.js`, the variants, `beacon.*`, `challenge.*`, `pow.*.worker.js`,
`variants/<id>.json` (server-only) and `sensor/dist/manifest.json` (`{buildId, file, sri, schemaVersion: 2, createdAt, variants, beacon, challenge}`; the build exits non-zero when any part fails; buildId = first 12 hex of SHA-256 of the file, sri =
sha384). The obfuscator seed is random per build (string-array base64 encoding, mangled identifiers, light
control-flow flattening at 10%), so two builds are never byte-identical. Old bundles in `dist/` are removed.
Size: 54.3 KB raw / 22.3 KB gzip (M2: 32.9 KB / 14.2 KB; +behaviour, key, beacon-free; budget 35 KB gzip) (budget 35 KB gzip).

**Edge integration:** the edge reads `AB_SENSOR_DIR/manifest.json`, serves `file` at `/__ab/s/<buildId>.js`
(`Cache-Control: no-cache`, strong ETag, 304 on match) and uses `sri` in the `integrity` attribute. The
script derives its own `build` value from its URL.

## Browser support
Chrome/Edge >= 90, Firefox >= 90, Safari/iOS >= 14, Samsung Internet, Android WebView, iOS WKWebView:
ES2019 output, no optional APIs without a feature check (`userAgentData`, `getBattery`, `gpu`, `deviceMemory`,
`RTCPeerConnection`, `OfflineAudioContext` incl. `webkit` prefix, `crypto.subtle`). Without WebCrypto the
`enc:"none"` envelope is sent.

## CSP (architecture 15.4, verified in all three engines)
Page CSP `default-src 'none'; script-src 'nonce-{N}' 'wasm-unsafe-eval'; connect-src 'self'; frame-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`.
Every probe works under exactly this policy in Chromium, Firefox and WebKit: no `securitypolicyviolation`
events and no console errors (inline WASM needs `'wasm-unsafe-eval'`; the about:blank iframe and DOM font
measurement are not CSP-governed; WebRTC/STUN is not subject to `connect-src`). One benign exception:
Firefox requests `/favicon.ico` itself and `default-src 'none'` (img-src) blocks it, logging one CSP console
message; Chromium and WebKit do not. No contract change is required (optional: ignore it).

## What automation exposes (Playwright 1.65 defaults; fixtures in `test/fixtures/`)
| | Chromium headless (shell) | Chromium headed | Firefox headless / headed | WebKit headless / headed |
|---|---|---|---|---|
| `webdriver` | true | true | true | true |
| `autoGlobals` | [] (`__playwright__binding__*` appear as soon as `exposeFunction`/init scripts are used, in all engines) | same | same | same |
| `cdp` | true (Runtime enabled) | true | false | true (inspector console agent) |
| `nativeTamper` | [] | [] | [] | [] |
| headless artifacts | `chromeObj=false`, `plugins=0`, `mimeTypes=0`, `permNotif=denied` vs `permQuery=prompt`, UA `HeadlessChrome` | `chromeObj=true`, plugins 5, `permNotif=default` | `plugins=0`; no `chrome` | plugins 5 / mimeTypes 2 |
| iframe consistency | match | match | match | **mismatch `screen`** (top frame emulated 1280x720, child frame real 1920x1080) |
| WebGL renderer | SwiftShader (software) | ANGLE Intel Iris Xe D3D11 | ANGLE Intel HD (`... or similar`) | `Apple GPU` (WinCairo build) |
| WebGPU | none (timeout) | intel / gen-12lp | none / empty strings | none |
| platform vs UA | Win32 / Windows | Win32 / Windows | Win32 / Windows | `Win32` with a **Macintosh UA** (impossible combination) |
| other | screen = outer = 1280x720 (no chrome), `touch=10` | viewport emulation 1280x720 | `touch=0/5` | no `OfflineAudioContext` (`audio:error`) |

`cdp` uses a console-serialisation probe (trapped `Error.name`/`message` getters passed to `console.debug`);
the older `Error.stack` getter variant no longer fires in current Chromium. A visitor with DevTools open also
triggers it (give it low weight). Firefox exposes no CDP-style tell.

## Test results
See the table below (filled from the last full run). Run: `npm test -w sensor` (unit + browser, headed
windows open briefly; `SENSOR_SKIP_HEADED=1` skips them; `SENSOR_SAVE_FIXTURES=1` rewrites fixtures).
Last full run (`npm test -w sensor`): 4 files, 63 tests passed (31 unit, 32 browser: 6 engine/mode combos x
4 flows, 6 full-collection, 2 WebRTC). Times in ms on the loaded dev machine (Windows 11, 8 cores, CPU 80%+
from parallel workers).

| Engine / mode | `dur` real flow (warm) | `dur` first visit (cold) | script served -> POST received | full collection, warm (all probes, no budget) | CSP violations |
|---|---|---|---|---|---|
| Chromium headless | 256 | 314 | 305 | 59 | 0 |
| Chromium headed | 386 | 642 | 459 | 71 | 0 |
| Firefox headless | 437 | 367 | 544 | 94 | 0 (favicon note above) |
| Firefox headed | 529 | 350 | 896 | 423 | 0 (favicon note above) |
| WebKit headless | 259 | 360 | 333 | 193 | 0 |
| WebKit headed | 264 | 238 | 375 | 158 | 0 |

`dur` above 250 is a synchronous probe (WebGL context creation, canvas/emoji font load, font probing) that
was already running when the deadline hit; the runner never *starts* new probes after the deadline and heavy
probes are skipped when they would not fit, so the page->POST delay stays around 300-550 ms on this loaded
machine (target <= 300 ms on an idle one; the warm full-collection column shows the real cost: 60-190 ms,
except Firefox headed 423 under load). Per-probe cost in the full-collection logs: webgl 10-100, canvas
6-28, iframe 28-130, fonts 55-320, wasm/audio 25-350 (async, includes queueing), rtt 85-400.
The browser tests assert `dur <= 1000` (hang/regression guard); the real numbers are logged (`RESULT`/`COLD`/`FULL` lines).


## Known limitations / notes for calibration (T-023a/b)
- A cold browser/renderer (first visit, GPU process start, font cache) often cannot finish canvas, fonts and
  iframe inside 250 ms: they appear as `canvas:skipped` etc. Missing is neutral, but `device_hash`
  inputs (canvas/fonts/audio) become unstable when they are missing; collectors must not treat a changed
  hash caused by missing parts as a new device without checking `err`.
- WebRTC ICE gathering took about 250 ms (Firefox) to 500-650 ms (Chromium) here, longer than the budget on
  a cold browser: `webrtc` is reported with `done:false` (partial) and the probe never exceeds the deadline.
  Its srflx/hasLocal logic is tested with a longer deadline against a local STUN stub (Chromium, Firefox);
  Playwright's WebKit build has no `RTCPeerConnection`.
- `rtt` uses Resource Timing (request -> response start) so main-thread jank from other probes does not
  inflate it; the first value includes connection setup.

### Edge image size (T-033)
`docker build -f edge/Dockerfile` (separately tagged, removed afterwards): **18.4 MB before** (milestone-3 head: plain sensor + beacon) -> **23.2 MB after** (64 variants + `variants/*.json` + challenge script + worker), +4.7 MB. The stage fails when the manifest lacks the beacon, challenge, worker or any of the `AB_SENSOR_VARIANTS` variants/maps.
