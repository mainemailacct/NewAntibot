# Bot-vs-human test matrix

Run `c639d5` started 2026-12-07T14:44:03.551Z; edge `https://localhost:8443`; n=5 per profile x scenario.

## Summary

- Bot detection rate (bot did not reach destination/targeted): **25.6% (23/90)**
- Human false-positive rate, real non-automated browsers (anything except destination/targeted): **n/a**
- Invisible-challenge pass rate (CHALLENGE ended at destination): all n/a; humans n/a
- Verified agents reaching the real destination: n/a
- Unresolved (stuck at the sensor page, a PoW page or a puzzle page, never completed): **0** (sensor 0, PoW 0, puzzle 0); client/edge errors (excluded from rates): 0
- PoW / puzzle challenge pass rate (served a challenge page, ended at the destination): all 60.0% (27/45); humans n/a; bots 60.0% (27/45)
- Human escalation rate (humans served a PoW or puzzle page): n/a - friction, never a block (16.1); puzzle shown to humans: n/a
- PoW solve time (server pow_ms, else client-measured): n=27, p50 246 ms, p95 486 ms, min 122 ms, max 970 ms
- Sensor round trip, browsers (sensor page response -> destination): n=67, p50 781 ms, p95 1320 ms - FAIL (target < 500 ms p50); every run uses a cold temp profile (GPU/process warm-up included), so this is an upper bound
- Whitelist propagation: 0.5 s (limit 30 s) - PASS - before: DECEIVE

## Human false positives by class and IP class

| class | ip class | n | FP | stuck at sensor |
| --- | --- | --- | --- | --- |

## Detection rate per bot category

| category | n | detected | rate |
| --- | --- | --- | --- |
| behavior_synthetic | 85 | 18 | 21.2% (18/85) |
| device_key_cloning | 5 | 5 | 100.0% (5/5) |

## Caught by layer (bots, dev decisions)

"phase 1:Lx" = decided at the request phase (decisive layer = most positive points); "sensor:Lx" = decided after the sensor phase; "unresolved" = never completed the sensor (no JS / non-browser).

Phases: "phase 1" (request), "sensor", "challenge" (PoW / puzzle verification, L6/L7); layers L1-L8 and ML (`ml.model`). "Caught in M2?" is the M2 edge's result for the same class (m2-report section 4; `n/a` = M3-only feature).

| profile | expected layer | n | detected | caught by | top signals | caught in M2? |
| --- | --- | --- | --- | --- | --- | --- |
| `mouse-linear` | L3 cdp -> PoW (escalation floor), then L6 pointer.linear / uncoalesced / click.centered in the challenge phase | 25 | 3 | challenge:L7 x3 | l2.headers.order_mismatch (3), l3.auto.cdp (3), l7.puzzle.failed (3) | no: M2 sensor: quiet CDP Chromium shows only l3.auto.cdp (risk 17-35 < Challenge, fail-open); stealth headless passed balanced 0/5 (m2 4.2, 6) |
| `mouse-bezier` | L3 cdp -> PoW; only L6 pointer.uncoalesced (0.8); expected to pass PoW, drag may be judged at the puzzle (strict) | 25 | 4 | challenge:L7 x4 | l2.headers.order_mismatch (4), l3.auto.cdp (4), l7.puzzle.failed (4) | no: same as mouse-linear: no L6 in M2, l3.auto.cdp alone never decoys (m2 6) |
| `mouse-replay` | L3 cdp -> PoW; L6 pointer.uncoalesced; identical replays are a candidate for a replay detector (not in 16.9) | 25 | 6 | challenge:L7 x6 | l2.headers.order_mismatch (6), l3.auto.cdp (6), l7.puzzle.failed (6) | no: same as mouse-linear |
| `mouse-hybrid-puzzle` | L6 drag.robotic + L7 puzzle (challenge phase, puzzle round) | 10 | 5 | challenge:L7 x4, challenge:L2 x1 | l2.headers.order_mismatch (5), l3.auto.cdp (5), l7.puzzle.failed (4) | no: no puzzle and no L6 in M2 |
| `key-cloner` | L7 key.fp_drift (>= 3 device hashes / >= 2 UA families per kid in 24 h) | 5 | 5 | sensor:L2 x5 | l2.ch.inconsistent (5), l2.headers.order_mismatch (5), l3.auto.cdp (5) | no: no device key in M2; stealth headless passed balanced (m2 4.2) |

## Matrix (profile x scenario)

Columns are final outcomes: destination, targeted, decoy, gen_decoy (the edge's generated decoy page), tarpit, block (403), stuck at the sensor / PoW / puzzle page, stuck at the M1 challenge, error (client/edge error, excluded from rates). Scenarios: `{mode}-invisible` = sensor auto, `{mode}-sensor-off` = M1 token flow, `{mode}-none` = no challenge (sensor off); `m3-...` = M3 scenarios (README).

| profile | expected | scenario | n | dest | targeted | decoy | gen_decoy | tarpit | block | stuck_sensor | stuck_pow | stuck_puzzle | stuck_chal | error |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `mouse-linear` | bot | m3-strict-pow | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-linear` | bot | m3-strict-interactive | 5 | 2 | 0 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-linear` | bot | m3-balanced-pow | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-linear` | bot | m3-balanced-interactive | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-linear` | bot | m3-balanced-pow-tracking | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-bezier` | bot | m3-strict-pow | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-bezier` | bot | m3-strict-interactive | 5 | 1 | 0 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-bezier` | bot | m3-balanced-pow | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-bezier` | bot | m3-balanced-interactive | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-bezier` | bot | m3-balanced-pow-tracking | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-replay` | bot | m3-strict-pow | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-replay` | bot | m3-strict-interactive | 5 | 3 | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-replay` | bot | m3-balanced-pow | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-replay` | bot | m3-balanced-interactive | 5 | 1 | 0 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-replay` | bot | m3-balanced-pow-tracking | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-hybrid-puzzle` | bot | m3-strict-interactive | 5 | 2 | 0 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-hybrid-puzzle` | bot | m3-balanced-interactive | 5 | 3 | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `key-cloner` | bot | m3-balanced-pow | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

## Per-profile rates and top signals

| profile | label | expected | result | top 5 signals (cases fired) |
| --- | --- | --- | --- | --- |
| `mouse-linear` | Headless Chromium (automation switches hidden), straight constant-speed CDP mouse moves + centred click on the PoW wait and the puzzle | bot | detected 12.0% (3/25) | l2.headers.order_mismatch (25), l1.tls.browser_match (25), l1.asn.residential (25), l3.auto.cdp (19), l7.puzzle.failed (3) |
| `mouse-bezier` | Headless Chromium, ghost-cursor-style Bezier mouse (ease, jitter, overshoot) through CDP | bot | detected 16.0% (4/25) | l2.headers.order_mismatch (25), l1.tls.browser_match (25), l1.asn.residential (25), l3.auto.cdp (21), l7.puzzle.failed (4) |
| `mouse-replay` | Headless Chromium replaying one recorded (synthetic stand-in) human mouse trajectory verbatim through CDP | bot | detected 24.0% (6/25) | l2.headers.order_mismatch (25), l1.tls.browser_match (25), l1.asn.residential (25), l1.proxy.session_burst (22), l3.auto.cdp (18) |
| `mouse-hybrid-puzzle` | Headless Chromium: Bezier mouse on the PoW wait, straight constant-speed drag on the puzzle | bot | detected 50.0% (5/10) | l2.headers.order_mismatch (10), l1.proxy.session_burst (10), l1.tls.browser_match (10), l1.asn.residential (10), l3.auto.cdp (8) |
| `key-cloner` | Headless Chromium keeping ONE IndexedDB device key across rotating fingerprints (UA family, timezone, hardware, canvas) | bot | detected 100.0% (5/5) | l2.ch.inconsistent (5), l2.headers.order_mismatch (5), l3.auto.cdp (5), l3.tamper.native (5), l1.tls.browser_match (5) |

## Layers L1-L8 and ML (detected non-humans)

Decisive = the layer with the most positive points in the deciding phase's score; "fired" = the layer has a positive signal in the final score.

| layer | decisive: request | decisive: sensor | decisive: challenge | fired in final score (cases) |
| --- | --- | --- | --- | --- |
| L1 | 0 | 0 | 0 | 38 |
| L2 | 0 | 5 | 1 | 90 |
| L3 | 0 | 0 | 0 | 71 |
| L4 | 0 | 0 | 0 | 0 |
| L5 | 0 | 0 | 0 | 2 |
| L6 | 0 | 0 | 0 | 18 |
| L7 | 0 | 0 | 17 | 17 |
| L8 | 0 | 0 | 0 | 0 |
| ML | 0 | 0 | 0 | 0 |

## Landing beacon verdicts (post-hoc, never changes the redirect)

Verdict heuristic: >= 3 positive L6 points or risk >= 70 = bot; `l6.input.natural` = human; else unknown. Harness humans produce little or no input, so "unknown" is the expected human result.

| profile | expected | n beacons | bot | human | unknown | top L6 signals |
| --- | --- | --- | --- | --- | --- | --- |
| `mouse-linear` | bot | 5 | 0 | 0 | 5 | - |
| `mouse-bezier` | bot | 5 | 0 | 0 | 5 | l6.pointer.uncoalesced (2) |
| `mouse-replay` | bot | 5 | 0 | 0 | 5 | l6.pointer.uncoalesced (4) |

## Conversions by verdict (simulated pixel and postback)

Humans always convert, bots that reached the destination convert every other run (bot conversions are the fraud signal). Final verdict: reached the destination = allowed; the harness never converts decoyed runs (no click id on decoys).

| ground truth | final verdict | pixel | postback | accepted (2xx) | value |
| --- | --- | --- | --- | --- | --- |
| bot | allowed | 6 | 3 | 9 | 449.10 |

## Skipped (headed)

Window-free run: 1 profile(s) open visible windows and were not run. They belong to the headed batch (`--allow-headed`, README).

- `mouse-bezier-headed`: skipped (headed)

## Environment notes

- node v26.7.0 on win32/x64; redis redis://localhost:6379/0
- Skipped profiles:
  - `mouse-bezier-headed`: skipped (headed)
  - `scenario m3-balanced-botauth-on`: needs the edge with AB_BOTAUTH_TRUSTED on (this run declares --botauth-trusted off)
- IP profile aws (AWS eu-central-1, datacenter): 3 IPs from documented fallback list
- IP profile gcp (Google Cloud, datacenter): 3 IPs from documented fallback list
- IP profile azure (Microsoft Azure, datacenter): 3 IPs from documented fallback list
- IP profile hetzner (Hetzner, datacenter): 3 IPs from documented fallback list
- IP profile digitalocean (DigitalOcean, datacenter): 3 IPs from documented fallback list
- IP profile comcast (Comcast (US cable), residential): 2 IPs from documented fallback list
- IP profile swisscom (Swisscom (CH), residential): 2 IPs from documented fallback list
- IP profile dtag (Deutsche Telekom (DE), residential): 2 IPs from documented fallback list
- IP profile orange (Orange (FR), residential): 2 IPs from documented fallback list
- IP profile tmobile (T-Mobile US (mobile), mobile): 2 IPs from documented fallback list
- IP profile verizon (Verizon Wireless (mobile), mobile): 2 IPs from documented fallback list
- IP profile tor (Tor exit (fallback list), tor): 3 IPs from documented fallback list
- IP profile googlebot (Googlebot published range, googlebot): 3 IPs from documented fallback list
