# Bot-vs-human test matrix

Run `c43d71` started 2026-12-08T15:55:29.422Z; edge `https://localhost:8443`; n=3 per profile x scenario.

## Summary

- Bot detection rate (bot did not reach destination/targeted): **83.3% (40/48)**
- Human false-positive rate, real non-automated browsers (anything except destination/targeted): **n/a**
- Invisible-challenge pass rate (CHALLENGE ended at destination): all 0.0% (0/30); humans n/a
- Verified agents reaching the real destination: n/a
- Unresolved (stuck at the sensor page, a PoW page or a puzzle page, never completed): **30** (sensor 0, PoW 0, puzzle 30); client/edge errors (excluded from rates): 0
- PoW / puzzle challenge pass rate (served a challenge page, ended at the destination): all 2.4% (1/41); humans n/a; bots 2.4% (1/41)
- Human escalation rate (humans served a PoW or puzzle page): n/a - friction, never a block (16.1); puzzle shown to humans: n/a
- PoW solve time (server pow_ms, else client-measured): n=30, p50 271 ms, p95 680 ms, min 126 ms, max 812 ms
- Sensor round trip, browsers (sensor page response -> destination): n=8, p50 568 ms, p95 1799 ms - FAIL (target < 500 ms p50); every run uses a cold temp profile (GPU/process warm-up included), so this is an upper bound
- Whitelist propagation: not run (skipped (--skip-whitelist))

## Human false positives by class and IP class

| class | ip class | n | FP | stuck at sensor |
| --- | --- | --- | --- | --- |

## Detection rate per bot category

| category | n | detected | rate |
| --- | --- | --- | --- |
| antidetect | 12 | 8 | 66.7% (8/12) |
| behavior_synthetic | 12 | 10 | 83.3% (10/12) |
| stealth_automation | 24 | 22 | 91.7% (22/24) |

## Caught by layer (bots, dev decisions)

"phase 1:Lx" = decided at the request phase (decisive layer = most positive points); "sensor:Lx" = decided after the sensor phase; "unresolved" = never completed the sensor (no JS / non-browser).

Phases: "phase 1" (request), "sensor", "challenge" (PoW / puzzle verification, L6/L7); layers L1-L8 and ML (`ml.model`). "Caught in M2?" is the M2 edge's result for the same class (m2-report section 4; `n/a` = M3-only feature).

| profile | expected layer | n | detected | caught by | top signals | caught in M2? |
| --- | --- | --- | --- | --- | --- | --- |
| `puppeteer-stealth-headed-m3` | L3 cdp -> PoW (escalation floor); M2: passed strict/balanced 0/9 | 12 | 12 | unresolved (puzzle page, never solved) x12 | l3.auto.cdp (12) | no: M2: 0/5 strict, 0/4 balanced (m2 4.4) |
| `playwright-stealth-headed-m3` | L3 cdp -> PoW (escalation floor); M2: passed strict/balanced 0/9 | 12 | 10 | unresolved (puzzle page, never solved) x10 | l3.auto.cdp (10) | no: M2: 0/4 strict, 0/5 balanced (m2 4.4) |
| `antidetect-noise-m3` | L4 canvas noise + L3 native tamper -> PoW; M2: passed (1/5, 0/5) | 12 | 8 | unresolved (puzzle page, never solved) x8 | l3.auto.cdp (8), l3.tamper.native (8) | no: M2: 1/5 strict, 0/5 balanced (m2 4.4) |
| `mouse-bezier-headed` | L3 cdp -> PoW; L6 uncoalesced; real compositor timing | 12 | 10 | challenge:L7 x10 | l2.headers.order_mismatch (10), l3.auto.cdp (10), l7.puzzle.failed (10) | no: headed stealth/automation with hidden switches passed 0/9 strict/balanced (m2 4.4) |

## Matrix (profile x scenario)

Columns are final outcomes: destination, targeted, decoy, gen_decoy (the edge's generated decoy page), tarpit, block (403), stuck at the sensor / PoW / puzzle page, stuck at the M1 challenge, error (client/edge error, excluded from rates). Scenarios: `{mode}-invisible` = sensor auto, `{mode}-sensor-off` = M1 token flow, `{mode}-none` = no challenge (sensor off); `m3-...` = M3 scenarios (README).

| profile | expected | scenario | n | dest | targeted | decoy | gen_decoy | tarpit | block | stuck_sensor | stuck_pow | stuck_puzzle | stuck_chal | error |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `puppeteer-stealth-headed-m3` | bot | m3-strict-pow | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 3 | 0 | 0 |
| `puppeteer-stealth-headed-m3` | bot | m3-strict-interactive | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 3 | 0 | 0 |
| `puppeteer-stealth-headed-m3` | bot | m3-balanced-pow | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 3 | 0 | 0 |
| `puppeteer-stealth-headed-m3` | bot | m3-balanced-interactive | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 3 | 0 | 0 |
| `playwright-stealth-headed-m3` | bot | m3-strict-pow | 3 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 0 |
| `playwright-stealth-headed-m3` | bot | m3-strict-interactive | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 3 | 0 | 0 |
| `playwright-stealth-headed-m3` | bot | m3-balanced-pow | 3 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 0 |
| `playwright-stealth-headed-m3` | bot | m3-balanced-interactive | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 3 | 0 | 0 |
| `antidetect-noise-m3` | bot | m3-strict-pow | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 3 | 0 | 0 |
| `antidetect-noise-m3` | bot | m3-strict-interactive | 3 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 0 |
| `antidetect-noise-m3` | bot | m3-balanced-pow | 3 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 0 |
| `antidetect-noise-m3` | bot | m3-balanced-interactive | 3 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 |
| `mouse-bezier-headed` | bot | m3-strict-pow | 3 | 2 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-bezier-headed` | bot | m3-strict-interactive | 3 | 0 | 0 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-bezier-headed` | bot | m3-balanced-pow | 3 | 0 | 0 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-bezier-headed` | bot | m3-balanced-interactive | 3 | 0 | 0 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

## Per-profile rates and top signals

| profile | label | expected | result | top 5 signals (cases fired) |
| --- | --- | --- | --- | --- |
| `puppeteer-stealth-headed-m3` | puppeteer-extra + stealth plugin, headed, against PoW / puzzle | bot | detected 100.0% (12/12) | l3.auto.cdp (12), l1.tls.browser_match (12), l1.asn.residential (12) |
| `playwright-stealth-headed-m3` | playwright-extra + stealth plugin, headed, against PoW / puzzle | bot | detected 83.3% (10/12) | l1.tls.browser_match (12), l1.asn.residential (12), l3.auto.cdp (10) |
| `antidetect-noise-m3` | Headed Chromium + canvas/audio noise and patched navigator (anti-detect imitation) against PoW / puzzle | bot | detected 66.7% (8/12) | l3.tamper.native (12), l1.tls.browser_match (12), l1.asn.residential (12), l3.auto.cdp (8) |
| `mouse-bezier-headed` | Headed Chromium, Bezier mouse through CDP on the PoW wait and the puzzle (real window) | bot | detected 83.3% (10/12) | l2.headers.order_mismatch (12), l1.tls.browser_match (12), l1.asn.residential (12), l3.auto.cdp (11), l6.pointer.uncoalesced (11) |

## Layers L1-L8 and ML (detected non-humans)

Decisive = the layer with the most positive points in the deciding phase's score; "fired" = the layer has a positive signal in the final score.

| layer | decisive: request | decisive: sensor | decisive: challenge | fired in final score (cases) |
| --- | --- | --- | --- | --- |
| L1 | 0 | 0 | 0 | 0 |
| L2 | 0 | 0 | 0 | 12 |
| L3 | 0 | 0 | 30 | 45 |
| L4 | 0 | 0 | 0 | 0 |
| L5 | 0 | 0 | 0 | 0 |
| L6 | 0 | 0 | 0 | 11 |
| L7 | 0 | 0 | 10 | 10 |
| L8 | 0 | 0 | 0 | 0 |
| ML | 0 | 0 | 0 | 0 |

## Environment notes

- node v26.7.0 on win32/x64; redis redis://localhost:6379/0
- Headed run (--allow-headed): 48 headed cases, estimated 26 min.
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
