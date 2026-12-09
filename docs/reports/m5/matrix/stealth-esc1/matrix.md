# Bot-vs-human test matrix

Run `923106` started 2026-12-08T12:29:13.433Z; edge `https://localhost:8443`; n=5 per profile x scenario.

## Summary

- Bot detection rate (bot did not reach destination/targeted): **40.0% (8/20)**
- Human false-positive rate, real non-automated browsers (anything except destination/targeted): **n/a**
- Invisible-challenge pass rate (CHALLENGE ended at destination): all 0.0% (0/6); humans n/a
- Verified agents reaching the real destination: n/a
- Unresolved (stuck at the sensor page, a PoW page or a puzzle page, never completed): **6** (sensor 0, PoW 0, puzzle 6); client/edge errors (excluded from rates): 0
- PoW / puzzle challenge pass rate (served a challenge page, ended at the destination): all 66.7% (12/18); humans n/a; bots 66.7% (12/18)
- Human escalation rate (humans served a PoW or puzzle page): n/a - friction, never a block (16.1); puzzle shown to humans: n/a
- PoW solve time (server pow_ms, else client-measured): n=18, p50 339 ms, p95 2639 ms, min 123 ms, max 2639 ms - above the 1.5 s p95 guardrail
- Sensor round trip, browsers (sensor page response -> destination): n=12, p50 1060 ms, p95 3386 ms - FAIL (target < 500 ms p50); every run uses a cold temp profile (GPU/process warm-up included), so this is an upper bound
- Whitelist propagation: 0.5 s (limit 30 s) - PASS - before: DECEIVE

## Human false positives by class and IP class

| class | ip class | n | FP | stuck at sensor |
| --- | --- | --- | --- | --- |

## Detection rate per bot category

| category | n | detected | rate |
| --- | --- | --- | --- |
| stealth_automation | 20 | 8 | 40.0% (8/20) |

## Caught by layer (bots, dev decisions)

"phase 1:Lx" = decided at the request phase (decisive layer = most positive points); "sensor:Lx" = decided after the sensor phase; "unresolved" = never completed the sensor (no JS / non-browser).

Phases: "phase 1" (request), "sensor", "challenge" (PoW / puzzle verification, L6/L7); layers L1-L8 and ML (`ml.model`). "Caught in M2?" is the M2 edge's result for the same class (m2-report section 4; `n/a` = M3-only feature).

| profile | expected layer | n | detected | caught by | top signals | caught in M2? |
| --- | --- | --- | --- | --- | --- | --- |
| `puppeteer-stealth-headless` | L3 sensor (CDP, native tamper, headless artifacts) | 10 | 3 | sensor:L2 x2, unresolved (puzzle page, never solved) x1 | l2.headers.order_mismatch (3), l3.auto.cdp (3), l1.proxy.session_burst (1) | partly: 5/5 strict, 0/5 balanced (m2 4.4) |
| `playwright-stealth-headless` | L3 sensor (CDP, native tamper, headless artifacts) | 10 | 5 | unresolved (puzzle page, never solved) x5 | l2.headers.order_mismatch (5), l3.auto.cdp (5), l3.tamper.native (5) | partly: 5/5 strict, 3/5 balanced (m2 4.4) |

## Matrix (profile x scenario)

Columns are final outcomes: destination, targeted, decoy, gen_decoy (the edge's generated decoy page), tarpit, block (403), stuck at the sensor / PoW / puzzle page, stuck at the M1 challenge, error (client/edge error, excluded from rates). Scenarios: `{mode}-invisible` = sensor auto, `{mode}-sensor-off` = M1 token flow, `{mode}-none` = no challenge (sensor off); `m3-...` = M3 scenarios (README).

| profile | expected | scenario | n | dest | targeted | decoy | gen_decoy | tarpit | block | stuck_sensor | stuck_pow | stuck_puzzle | stuck_chal | error |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `puppeteer-stealth-headless` | bot | m3-strict-pow | 5 | 3 | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `puppeteer-stealth-headless` | bot | m3-balanced-pow | 5 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 |
| `playwright-stealth-headless` | bot | m3-strict-pow | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-stealth-headless` | bot | m3-balanced-pow | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |

## Per-profile rates and top signals

| profile | label | expected | result | top 5 signals (cases fired) |
| --- | --- | --- | --- | --- |
| `puppeteer-stealth-headless` | puppeteer-extra + stealth plugin, headless | bot | detected 30.0% (3/10) | l2.headers.order_mismatch (10), l3.auto.cdp (10), l1.tls.browser_match (10), l1.asn.residential (10), l4.hw.implausible (9) |
| `playwright-stealth-headless` | playwright-extra + stealth plugin, headless | bot | detected 50.0% (5/10) | l2.headers.order_mismatch (10), l3.auto.cdp (10), l1.tls.browser_match (10), l1.asn.residential (10), l3.tamper.native (10) |

## Layers L1-L8 and ML (detected non-humans)

Decisive = the layer with the most positive points in the deciding phase's score; "fired" = the layer has a positive signal in the final score.

| layer | decisive: request | decisive: sensor | decisive: challenge | fired in final score (cases) |
| --- | --- | --- | --- | --- |
| L1 | 0 | 0 | 0 | 4 |
| L2 | 0 | 2 | 6 | 20 |
| L3 | 0 | 0 | 0 | 20 |
| L4 | 0 | 0 | 0 | 9 |
| L5 | 0 | 0 | 0 | 4 |
| L6 | 0 | 0 | 0 | 0 |
| L7 | 0 | 0 | 0 | 0 |
| L8 | 0 | 0 | 0 | 0 |
| ML | 0 | 0 | 0 | 0 |

## Environment notes

- node v26.7.0 on win32/x64; redis redis://localhost:6379/0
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
