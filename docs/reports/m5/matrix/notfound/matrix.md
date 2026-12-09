# Bot-vs-human test matrix

Run `83d0d2` started 2026-12-08T12:41:37.919Z; edge `https://localhost:8443`; n=5 per profile x scenario.

## Summary

- Bot detection rate (bot did not reach destination/targeted): **87.5% (70/80)**
- Human false-positive rate, real non-automated browsers (anything except destination/targeted): **n/a**
- Probes (header-only residential/mobile IP clients, not humans, never run JS): reached destination 0.0% (0/10); stuck at sensor 0.0% (0/10)
- Invisible-challenge pass rate (CHALLENGE ended at destination): all n/a; humans n/a
- Verified agents reaching the real destination: 100.0% (10/10)
- Unresolved (stuck at the sensor page, a PoW page or a puzzle page, never completed): **10** (sensor 10, PoW 0, puzzle 0); client/edge errors (excluded from rates): 0
- Sensor round trip, browsers (sensor page response -> destination): n=10, p50 904 ms, p95 1425 ms - FAIL (target < 500 ms p50); every run uses a cold temp profile (GPU/process warm-up included), so this is an upper bound
- Whitelist propagation: 0.5 s (limit 30 s) - PASS - before: DECEIVE

## Human false positives by class and IP class

| class | ip class | n | FP | stuck at sensor |
| --- | --- | --- | --- | --- |

## Detection rate per bot category

| category | n | detected | rate |
| --- | --- | --- | --- |
| datacenter_ip | 10 | 10 | 100.0% (10/10) |
| headless_browser | 10 | 10 | 100.0% (10/10) |
| http_tool | 10 | 10 | 100.0% (10/10) |
| sensor_forgery | 10 | 10 | 100.0% (10/10) |
| spoofed_agent | 10 | 10 | 100.0% (10/10) |
| spoofed_ua_library | 10 | 10 | 100.0% (10/10) |
| stealth_automation | 10 | 0 | 0.0% (0/10) |
| tls_impersonation | 10 | 10 | 100.0% (10/10) |

## Caught by layer (bots, dev decisions)

"phase 1:Lx" = decided at the request phase (decisive layer = most positive points); "sensor:Lx" = decided after the sensor phase; "unresolved" = never completed the sensor (no JS / non-browser).

Phases: "phase 1" (request), "sensor", "challenge" (PoW / puzzle verification, L6/L7); layers L1-L8 and ML (`ml.model`). "Caught in M2?" is the M2 edge's result for the same class (m2-report section 4; `n/a` = M3-only feature).

| profile | expected layer | n | detected | caught by | top signals | caught in M2? |
| --- | --- | --- | --- | --- | --- | --- |
| `curl-windows` | - | 10 | 10 | phase 1:L2 x10 | l1.tls.automation_lib (10), l2.ua.automation_tool (10) | yes: http tools / libraries 100 % (m2 4.2) |
| `python-requests-spoofed` | - | 10 | 10 | phase 1:L1 x10 | l1.tls.automation_lib (10), l1.tls.ua_mismatch (10), l2.ch.inconsistent (10) | yes: http tools / libraries 100 % (m2 4.2) |
| `playwright-chromium-headless` | L2/L3 (HeadlessChrome UA at phase 1; webdriver in sensor) | 10 | 10 | phase 1:L2 x10 | l2.ua.automation_tool (10) | - |
| `ip-datacenter-aws` | - | 10 | 10 | phase 1:L1 x10 | l1.tls.automation_lib (10), l2.h2.fingerprint_mismatch (10), l2.headers.order_mismatch (7) | yes: datacenter / Tor IPs 100 % (m2 4.2) |
| `ip-aws-googlebot-ua` | - | 10 | 10 | phase 1:L1 x10 | l1.agent.claimed_unverified (10), l1.asn.datacenter (10), l1.tls.automation_lib (10) | - |
| `puppeteer-stealth-headless` | L3 sensor (CDP, native tamper, headless artifacts) | 10 | 0 | - | - | partly: 5/5 strict, 0/5 balanced (m2 4.4) |
| `curl-impersonate` | passes L1/L2; caught only as unresolved (never completes the sensor) | 10 | 10 | unresolved (sensor not run) x10 | - | partly: strict/balanced: stuck at the sensor page (unresolved); permissive: reaches the destination (m2 4.2) |
| `sensor-forge` | L5 cross-layer (TLS fingerprint vs claimed Chrome) + L2 consistency | 10 | 10 | phase 1:L1 x10 | l1.tls.automation_lib (10), l1.tls.ua_mismatch (10), l2.headers.order_mismatch (10) | yes: 100 % (m2 4.2) |

## Matrix (profile x scenario)

Columns are final outcomes: destination, targeted, decoy, gen_decoy (the edge's generated decoy page), tarpit, block (403), stuck at the sensor / PoW / puzzle page, stuck at the M1 challenge, error (client/edge error, excluded from rates). Scenarios: `{mode}-invisible` = sensor auto, `{mode}-sensor-off` = M1 token flow, `{mode}-none` = no challenge (sensor off); `m3-...` = M3 scenarios (README).

| profile | expected | scenario | n | dest | targeted | decoy | gen_decoy | tarpit | block | stuck_sensor | stuck_pow | stuck_puzzle | stuck_chal | error |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `curl-windows` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `curl-windows` | bot | balanced-notfound | 5 | 0 | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `python-requests-spoofed` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `python-requests-spoofed` | bot | balanced-notfound | 5 | 0 | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `playwright-chromium-headless` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-chromium-headless` | bot | balanced-notfound | 5 | 0 | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-aws` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-aws` | bot | balanced-notfound | 5 | 0 | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `ip-residential` | human (probe) | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-residential` | human (probe) | balanced-notfound | 5 | 0 | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `ip-googlebot-verified` | verified agent | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-googlebot-verified` | verified agent | balanced-notfound | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-aws-googlebot-ua` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-aws-googlebot-ua` | bot | balanced-notfound | 5 | 0 | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `puppeteer-stealth-headless` | bot | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `puppeteer-stealth-headless` | bot | balanced-notfound | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `curl-impersonate` | bot | balanced-invisible | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 |
| `curl-impersonate` | bot | balanced-notfound | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 |
| `sensor-forge` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `sensor-forge` | bot | balanced-notfound | 5 | 0 | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |

## Per-profile rates and top signals

| profile | label | expected | result | top 5 signals (cases fired) |
| --- | --- | --- | --- | --- |
| `curl-windows` | curl.exe (Windows host) | bot | detected 100.0% (10/10) | l2.ua.automation_tool (10), l1.tls.automation_lib (10) |
| `python-requests-spoofed` | Python requests, spoofed Chrome UA | bot | detected 100.0% (10/10) | l1.tls.automation_lib (10), l1.tls.ua_mismatch (10), l2.ch.inconsistent (10), l2.headers.order_mismatch (10), l2.secfetch.missing (10) |
| `playwright-chromium-headless` | Playwright Chromium headless (new headless) | bot | detected 100.0% (10/10) | l2.ua.automation_tool (10), l1.tls.browser_match (10) |
| `ip-datacenter-aws` | Chrome-like headers from AWS IP | bot | detected 100.0% (10/10) | l2.h2.fingerprint_mismatch (10), l2.headers.order_mismatch (10), l1.tls.automation_lib (10), l1.asn.datacenter (10), l2.secfetch.missing (10) |
| `ip-residential` | probe: Chrome-like headers from residential ISP IPs (header-only, no JS) | human | FP 100.0% (10/10); invisible-challenge pass n/a | l1.tls.automation_lib (10), l1.tls.ua_mismatch (10), l2.h2.fingerprint_mismatch (10), l2.headers.order_mismatch (10), l2.secfetch.missing (10) |
| `ip-googlebot-verified` | Googlebot UA from Googlebot range (verified agent) | verified agent | reached destination 100.0% (10/10) | l1.tls.automation_lib (10) |
| `ip-aws-googlebot-ua` | Googlebot UA from AWS IP (spoofed crawler) | bot | detected 100.0% (10/10) | l1.agent.claimed_unverified (10), l1.tls.automation_lib (10), l1.asn.datacenter (10), l1.ip.flagged (10) |
| `puppeteer-stealth-headless` | puppeteer-extra + stealth plugin, headless | bot | detected 0.0% (0/10) | l2.headers.order_mismatch (10), l1.tls.browser_match (10), l1.asn.residential (10), l4.hw.implausible (9), l3.auto.cdp (8) |
| `curl-impersonate` | curl_cffi with Chrome TLS/HTTP2 profile (never runs JS) | bot | detected 100.0% (10/10) | l1.tls.browser_match (10), l1.asn.residential (10) |
| `sensor-forge` | HTTP client posting a forged clean-Chrome payload encrypted with the page key | bot | detected 100.0% (10/10) | l1.tls.automation_lib (10), l2.headers.order_mismatch (10), l1.tls.ua_mismatch (10), l1.asn.residential (10), l1.tls.legacy (10) |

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
