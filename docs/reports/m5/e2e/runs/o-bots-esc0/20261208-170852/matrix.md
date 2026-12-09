# Bot-vs-human test matrix

Run `fde4ba` started 2026-12-08T16:08:52.050Z; edge `https://localhost:8443`; n=3 per profile x scenario.

## Summary

- Bot detection rate (bot did not reach destination/targeted): **0.0% (0/24)**
- Human false-positive rate, real non-automated browsers (anything except destination/targeted): **n/a**
- Invisible-challenge pass rate (CHALLENGE ended at destination): all n/a; humans n/a
- Verified agents reaching the real destination: n/a
- Unresolved (stuck at the sensor page, a PoW page or a puzzle page, never completed): **0** (sensor 0, PoW 0, puzzle 0); client/edge errors (excluded from rates): 0
- PoW / puzzle challenge pass rate (served a challenge page, ended at the destination): all 100.0% (19/19); humans n/a; bots 100.0% (19/19)
- Human escalation rate (humans served a PoW or puzzle page): n/a - friction, never a block (16.1); puzzle shown to humans: n/a
- PoW solve time (server pow_ms, else client-measured): n=19, p50 366 ms, p95 741 ms, min 122 ms, max 741 ms
- Sensor round trip, browsers (sensor page response -> destination): n=24, p50 1146 ms, p95 1707 ms - FAIL (target < 500 ms p50); every run uses a cold temp profile (GPU/process warm-up included), so this is an upper bound
- Whitelist propagation: not run (skipped (--skip-whitelist))

## Human false positives by class and IP class

| class | ip class | n | FP | stuck at sensor |
| --- | --- | --- | --- | --- |

## Detection rate per bot category

| category | n | detected | rate |
| --- | --- | --- | --- |
| antidetect | 6 | 0 | 0.0% (0/6) |
| behavior_synthetic | 6 | 0 | 0.0% (0/6) |
| stealth_automation | 12 | 0 | 0.0% (0/12) |

## Caught by layer (bots, dev decisions)

"phase 1:Lx" = decided at the request phase (decisive layer = most positive points); "sensor:Lx" = decided after the sensor phase; "unresolved" = never completed the sensor (no JS / non-browser).

Phases: "phase 1" (request), "sensor", "challenge" (PoW / puzzle verification, L6/L7); layers L1-L8 and ML (`ml.model`). "Caught in M2?" is the M2 edge's result for the same class (m2-report section 4; `n/a` = M3-only feature).

| profile | expected layer | n | detected | caught by | top signals | caught in M2? |
| --- | --- | --- | --- | --- | --- | --- |
| `puppeteer-stealth-headed-m3` | L3 cdp -> PoW (escalation floor); M2: passed strict/balanced 0/9 | 6 | 0 | - | - | no: M2: 0/5 strict, 0/4 balanced (m2 4.4) |
| `playwright-stealth-headed-m3` | L3 cdp -> PoW (escalation floor); M2: passed strict/balanced 0/9 | 6 | 0 | - | - | no: M2: 0/4 strict, 0/5 balanced (m2 4.4) |
| `antidetect-noise-m3` | L4 canvas noise + L3 native tamper -> PoW; M2: passed (1/5, 0/5) | 6 | 0 | - | - | no: M2: 1/5 strict, 0/5 balanced (m2 4.4) |
| `mouse-bezier-headed` | L3 cdp -> PoW; L6 uncoalesced; real compositor timing | 6 | 0 | - | - | no: headed stealth/automation with hidden switches passed 0/9 strict/balanced (m2 4.4) |

## Matrix (profile x scenario)

Columns are final outcomes: destination, targeted, decoy, gen_decoy (the edge's generated decoy page), tarpit, block (403), stuck at the sensor / PoW / puzzle page, stuck at the M1 challenge, error (client/edge error, excluded from rates). Scenarios: `{mode}-invisible` = sensor auto, `{mode}-sensor-off` = M1 token flow, `{mode}-none` = no challenge (sensor off); `m3-...` = M3 scenarios (README).

| profile | expected | scenario | n | dest | targeted | decoy | gen_decoy | tarpit | block | stuck_sensor | stuck_pow | stuck_puzzle | stuck_chal | error |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `puppeteer-stealth-headed-m3` | bot | m3-strict-pow | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `puppeteer-stealth-headed-m3` | bot | m3-balanced-pow | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-stealth-headed-m3` | bot | m3-strict-pow | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-stealth-headed-m3` | bot | m3-balanced-pow | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `antidetect-noise-m3` | bot | m3-strict-pow | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `antidetect-noise-m3` | bot | m3-balanced-pow | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-bezier-headed` | bot | m3-strict-pow | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-bezier-headed` | bot | m3-balanced-pow | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

## Per-profile rates and top signals

| profile | label | expected | result | top 5 signals (cases fired) |
| --- | --- | --- | --- | --- |
| `puppeteer-stealth-headed-m3` | puppeteer-extra + stealth plugin, headed, against PoW / puzzle | bot | detected 0.0% (0/6) | l1.tls.browser_match (6), l1.asn.residential (6), l3.auto.cdp (4) |
| `playwright-stealth-headed-m3` | playwright-extra + stealth plugin, headed, against PoW / puzzle | bot | detected 0.0% (0/6) | l1.tls.browser_match (6), l1.asn.residential (6), l3.auto.cdp (3), l1.proxy.session_burst (2) |
| `antidetect-noise-m3` | Headed Chromium + canvas/audio noise and patched navigator (anti-detect imitation) against PoW / puzzle | bot | detected 0.0% (0/6) | l3.auto.cdp (6), l3.tamper.native (6), l1.tls.browser_match (6), l1.asn.residential (6), l1.proxy.session_burst (3) |
| `mouse-bezier-headed` | Headed Chromium, Bezier mouse through CDP on the PoW wait and the puzzle (real window) | bot | detected 0.0% (0/6) | l2.headers.order_mismatch (6), l3.auto.cdp (6), l1.tls.browser_match (6), l1.asn.residential (6), l6.input.natural (1) |

## Environment notes

- node v26.7.0 on win32/x64; redis redis://localhost:6379/0
- Headed run (--allow-headed): 24 headed cases, estimated 13 min.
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
