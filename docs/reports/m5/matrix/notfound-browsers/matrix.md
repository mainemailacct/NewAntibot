# Bot-vs-human test matrix

Run `f5e3b9` started 2026-12-08T12:45:41.992Z; edge `https://localhost:8443`; n=5 per profile x scenario.

## Summary

- Bot detection rate (bot did not reach destination/targeted): **85.7% (30/35)**
- Human false-positive rate, real non-automated browsers (anything except destination/targeted): **n/a**
- Invisible-challenge pass rate (CHALLENGE ended at destination): all n/a; humans n/a
- Verified agents reaching the real destination: n/a
- Unresolved (stuck at the sensor page, a PoW page or a puzzle page, never completed): **0** (sensor 0, PoW 0, puzzle 0); client/edge errors (excluded from rates): 0
- Sensor round trip, browsers (sensor page response -> destination): n=5, p50 1171 ms, p95 1715 ms - FAIL (target < 500 ms p50); every run uses a cold temp profile (GPU/process warm-up included), so this is an upper bound
- Whitelist propagation: 0.5 s (limit 30 s) - PASS - before: DECEIVE

## Human false positives by class and IP class

| class | ip class | n | FP | stuck at sensor |
| --- | --- | --- | --- | --- |

## Detection rate per bot category

| category | n | detected | rate |
| --- | --- | --- | --- |
| behavior_synthetic | 5 | 0 | 0.0% (0/5) |
| headless_browser | 20 | 20 | 100.0% (20/20) |
| stealth_headless | 10 | 10 | 100.0% (10/10) |

## Caught by layer (bots, dev decisions)

"phase 1:Lx" = decided at the request phase (decisive layer = most positive points); "sensor:Lx" = decided after the sensor phase; "unresolved" = never completed the sensor (no JS / non-browser).

Phases: "phase 1" (request), "sensor", "challenge" (PoW / puzzle verification, L6/L7); layers L1-L8 and ML (`ml.model`). "Caught in M2?" is the M2 edge's result for the same class (m2-report section 4; `n/a` = M3-only feature).

| profile | expected layer | n | detected | caught by | top signals | caught in M2? |
| --- | --- | --- | --- | --- | --- | --- |
| `playwright-chromium-stealth-lite` | L3 sensor (webdriver / automation globals) | 10 | 10 | sensor:L3 x10 | l3.auto.cdp (10), l3.auto.webdriver (10), l4.device.bad_history (6) | - |
| `playwright-firefox-headless` | L3 sensor (navigator.webdriver) | 10 | 10 | sensor:L3 x10 | l3.auto.webdriver (10) | - |
| `playwright-webkit-headless` | L3 sensor (navigator.webdriver) | 10 | 10 | sensor:L3 x10 | l2.h2.fingerprint_mismatch (10), l3.auto.webdriver (10), l5.platform.impossible (9) | - |
| `mouse-linear` | L3 cdp -> PoW (escalation floor), then L6 pointer.linear / uncoalesced / click.centered in the challenge phase | 5 | 0 | - | - | no: M2 sensor: quiet CDP Chromium shows only l3.auto.cdp (risk 17-35 < Challenge, fail-open); stealth headless passed balanced 0/5 (m2 4.2, 6) |

## Matrix (profile x scenario)

Columns are final outcomes: destination, targeted, decoy, gen_decoy (the edge's generated decoy page), tarpit, block (403), stuck at the sensor / PoW / puzzle page, stuck at the M1 challenge, error (client/edge error, excluded from rates). Scenarios: `{mode}-invisible` = sensor auto, `{mode}-sensor-off` = M1 token flow, `{mode}-none` = no challenge (sensor off); `m3-...` = M3 scenarios (README).

| profile | expected | scenario | n | dest | targeted | decoy | gen_decoy | tarpit | block | stuck_sensor | stuck_pow | stuck_puzzle | stuck_chal | error |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `playwright-chromium-stealth-lite` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-chromium-stealth-lite` | bot | balanced-notfound | 5 | 0 | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `playwright-firefox-headless` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-firefox-headless` | bot | balanced-notfound | 5 | 0 | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `playwright-webkit-headless` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-webkit-headless` | bot | balanced-notfound | 5 | 0 | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `mouse-linear` | bot | balanced-notfound | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

## Per-profile rates and top signals

| profile | label | expected | result | top 5 signals (cases fired) |
| --- | --- | --- | --- | --- |
| `playwright-chromium-stealth-lite` | Playwright Chromium headless, UA + sec-ch-ua overridden (stealth-lite) | bot | detected 100.0% (10/10) | l3.auto.webdriver (10), l3.auto.cdp (10), l1.tls.browser_match (10), l4.device.bad_history (6) |
| `playwright-firefox-headless` | Playwright Firefox headless | bot | detected 100.0% (10/10) | l3.auto.webdriver (10), l1.tls.browser_match (10) |
| `playwright-webkit-headless` | Playwright WebKit headless | bot | detected 100.0% (10/10) | l3.auto.webdriver (10), l2.h2.fingerprint_mismatch (10), l2.headers.order_mismatch (10), l3.auto.cdp (10), l3.iframe.inconsistent (10) |
| `mouse-linear` | Headless Chromium (automation switches hidden), straight constant-speed CDP mouse moves + centred click on the PoW wait and the puzzle | bot | detected 0.0% (0/5) | l2.headers.order_mismatch (5), l1.tls.browser_match (5), l1.asn.residential (5), l3.auto.cdp (4) |

## Environment notes

- node v26.7.0 on win32/x64; redis redis://localhost:6379/0
- Skipped profiles:
  - `selenium-chrome-headless`: python module selenium missing (npm run setup)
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
