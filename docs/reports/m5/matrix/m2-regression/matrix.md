# Bot-vs-human test matrix

Run `2ee4b9` started 2026-12-08T12:36:07.202Z; edge `https://localhost:8443`; n=5 per profile x scenario.

## Summary

- Bot detection rate (bot did not reach destination/targeted): **87.6% (353/403)**
- Human false-positive rate, real non-automated browsers (anything except destination/targeted): **n/a**
- Invisible-challenge pass rate (CHALLENGE ended at destination): all n/a; humans n/a
- Verified agents reaching the real destination: 100.0% (15/15)
- Unresolved (stuck at the sensor page, a PoW page or a puzzle page, never completed): **9** (sensor 9, PoW 0, puzzle 0); client/edge errors (excluded from rates): 2
- Sensor round trip, browsers (sensor page response -> destination): n=20, p50 650 ms, p95 1521 ms - FAIL (target < 500 ms p50); every run uses a cold temp profile (GPU/process warm-up included), so this is an upper bound
- Whitelist propagation: 0.5 s (limit 30 s) - PASS - before: DECEIVE

## Human false positives by class and IP class

| class | ip class | n | FP | stuck at sensor |
| --- | --- | --- | --- | --- |

## Detection rate per bot category

| category | n | detected | rate |
| --- | --- | --- | --- |
| datacenter_ip | 75 | 75 | 100.0% (75/75) |
| headless_browser | 59 | 49 | 83.1% (49/59) |
| http_library | 45 | 45 | 100.0% (45/45) |
| http_tool | 45 | 45 | 100.0% (45/45) |
| sensor_forgery | 30 | 30 | 100.0% (30/30) |
| spoofed_agent | 15 | 15 | 100.0% (15/15) |
| spoofed_ua_library | 60 | 60 | 100.0% (60/60) |
| stealth_automation | 30 | 0 | 0.0% (0/30) |
| stealth_headless | 15 | 10 | 66.7% (10/15) |
| tls_impersonation | 14 | 9 | 64.3% (9/14) |
| tor | 15 | 15 | 100.0% (15/15) |

## Caught by layer (bots, dev decisions)

"phase 1:Lx" = decided at the request phase (decisive layer = most positive points); "sensor:Lx" = decided after the sensor phase; "unresolved" = never completed the sensor (no JS / non-browser).

Phases: "phase 1" (request), "sensor", "challenge" (PoW / puzzle verification, L6/L7); layers L1-L8 and ML (`ml.model`). "Caught in M2?" is the M2 edge's result for the same class (m2-report section 4; `n/a` = M3-only feature).

| profile | expected layer | n | detected | caught by | top signals | caught in M2? |
| --- | --- | --- | --- | --- | --- | --- |
| `curl-windows` | - | 15 | 15 | phase 1:L2 x15 | l1.tls.automation_lib (15), l2.ua.automation_tool (15) | yes: http tools / libraries 100 % (m2 4.2) |
| `curl-linux-docker` | - | 15 | 15 | phase 1:L2 x15 | l1.tls.automation_lib (15), l2.ua.automation_tool (15) | yes: http tools / libraries 100 % (m2 4.2) |
| `wget-busybox-docker` | - | 15 | 15 | phase 1:L2 x15 | l1.tls.automation_lib (15), l2.ua.automation_tool (15) | yes: http tools / libraries 100 % (m2 4.2) |
| `python-requests-default` | - | 15 | 15 | phase 1:L2 x15 | l1.tls.automation_lib (15), l2.ua.automation_tool (15) | yes: http tools / libraries 100 % (m2 4.2) |
| `python-requests-spoofed` | - | 15 | 15 | phase 1:L1 x15 | l1.tls.automation_lib (15), l1.tls.ua_mismatch (15), l2.ch.inconsistent (15) | yes: http tools / libraries 100 % (m2 4.2) |
| `python-httpx-h2-chrome` | - | 15 | 15 | phase 1:L1 x15 | l1.tls.automation_lib (15), l1.tls.ua_mismatch (15), l2.headers.order_mismatch (15) | yes: http tools / libraries 100 % (m2 4.2) |
| `go-nethttp-spoofed` | - | 15 | 15 | phase 1:L2 x15 | l1.tls.automation_lib (15), l1.tls.ua_mismatch (15), l2.ch.inconsistent (15) | yes: http tools / libraries 100 % (m2 4.2) |
| `node-fetch-default` | - | 15 | 15 | phase 1:L2 x15 | l1.tls.automation_lib (15), l2.ua.automation_tool (15) | yes: http tools / libraries 100 % (m2 4.2) |
| `node-fetch-spoofed` | - | 15 | 15 | phase 1:L2 x15 | l1.tls.automation_lib (15), l1.tls.ua_mismatch (15), l2.h2.fingerprint_mismatch (15) | yes: http tools / libraries 100 % (m2 4.2) |
| `axios-default` | - | 15 | 15 | phase 1:L2 x15 | l1.tls.automation_lib (15), l2.ua.automation_tool (15) | yes: http tools / libraries 100 % (m2 4.2) |
| `puppeteer-headless-shell` | L2/L3 (HeadlessChrome UA; webdriver in sensor) | 15 | 15 | phase 1:L2 x15 | l2.ua.automation_tool (15) | - |
| `playwright-chromium-headless` | L2/L3 (HeadlessChrome UA at phase 1; webdriver in sensor) | 15 | 15 | phase 1:L2 x15 | l2.ua.automation_tool (15) | - |
| `playwright-chromium-stealth-lite` | L3 sensor (webdriver / automation globals) | 15 | 10 | sensor:L3 x10 | l3.auto.webdriver (10), l3.auto.cdp (9), l4.device.bad_history (5) | - |
| `playwright-firefox-headless` | L3 sensor (navigator.webdriver) | 15 | 10 | sensor:L3 x10 | l3.auto.webdriver (10) | - |
| `ip-datacenter-aws` | - | 15 | 15 | phase 1:L1 x15 | l1.tls.automation_lib (15), l2.h2.fingerprint_mismatch (15), l2.headers.order_mismatch (12) | yes: datacenter / Tor IPs 100 % (m2 4.2) |
| `ip-datacenter-gcp` | - | 15 | 15 | phase 1:L1 x15 | l1.tls.automation_lib (15), l2.h2.fingerprint_mismatch (15), l2.headers.order_mismatch (12) | yes: datacenter / Tor IPs 100 % (m2 4.2) |
| `ip-datacenter-azure` | - | 15 | 15 | phase 1:L1 x15 | l1.tls.automation_lib (15), l2.h2.fingerprint_mismatch (15), l2.headers.order_mismatch (12) | yes: datacenter / Tor IPs 100 % (m2 4.2) |
| `ip-datacenter-hetzner` | - | 15 | 15 | phase 1:L1 x15 | l1.tls.automation_lib (15), l2.h2.fingerprint_mismatch (15), l2.headers.order_mismatch (12) | yes: datacenter / Tor IPs 100 % (m2 4.2) |
| `ip-datacenter-digitalocean` | - | 15 | 15 | phase 1:L1 x15 | l1.tls.automation_lib (15), l2.h2.fingerprint_mismatch (15), l2.headers.order_mismatch (12) | yes: datacenter / Tor IPs 100 % (m2 4.2) |
| `ip-tor-exit` | - | 15 | 15 | phase 1:L1 x15 | l1.ip.tor_exit (15), l1.tls.automation_lib (15), l2.h2.fingerprint_mismatch (15) | yes: datacenter / Tor IPs 100 % (m2 4.2) |
| `ip-aws-googlebot-ua` | - | 15 | 15 | phase 1:L1 x15 | l1.agent.claimed_unverified (15), l1.asn.datacenter (15), l1.tls.automation_lib (15) | - |
| `puppeteer-stealth-headless` | L3 sensor (CDP, native tamper, headless artifacts) | 15 | 0 | - | - | partly: 5/5 strict, 0/5 balanced (m2 4.4) |
| `playwright-stealth-headless` | L3 sensor (CDP, native tamper, headless artifacts) | 15 | 0 | - | - | partly: 5/5 strict, 3/5 balanced (m2 4.4) |
| `playwright-webkit-headless` | L3 sensor (navigator.webdriver) | 14 | 9 | sensor:L3 x9 | l2.h2.fingerprint_mismatch (9), l3.auto.webdriver (9), l5.platform.impossible (8) | - |
| `curl-impersonate` | passes L1/L2; caught only as unresolved (never completes the sensor) | 14 | 9 | unresolved (sensor not run) x9 | l1.proxy.fp_diversity (2) | partly: strict/balanced: stuck at the sensor page (unresolved); permissive: reaches the destination (m2 4.2) |
| `sensor-forge` | L5 cross-layer (TLS fingerprint vs claimed Chrome) + L2 consistency | 15 | 15 | phase 1:L1 x10, sensor:L3 x5 | l1.tls.automation_lib (15), l2.headers.order_mismatch (15), l1.tls.ua_mismatch (10) | yes: 100 % (m2 4.2) |
| `sensor-replay` | sensor ticket (single use -> l3.sensor.invalid, VetoBot) | 15 | 15 | phase 1:L1 x10, sensor:L3 x5 | l1.tls.automation_lib (10), l1.tls.ua_mismatch (10), l2.headers.order_mismatch (10) | yes: 100 % (m2 4.2) |

## Matrix (profile x scenario)

Columns are final outcomes: destination, targeted, decoy, gen_decoy (the edge's generated decoy page), tarpit, block (403), stuck at the sensor / PoW / puzzle page, stuck at the M1 challenge, error (client/edge error, excluded from rates). Scenarios: `{mode}-invisible` = sensor auto, `{mode}-sensor-off` = M1 token flow, `{mode}-none` = no challenge (sensor off); `m3-...` = M3 scenarios (README).

| profile | expected | scenario | n | dest | targeted | decoy | gen_decoy | tarpit | block | stuck_sensor | stuck_pow | stuck_puzzle | stuck_chal | error |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `curl-windows` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `curl-windows` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `curl-windows` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `curl-linux-docker` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `curl-linux-docker` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `curl-linux-docker` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `wget-busybox-docker` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `wget-busybox-docker` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `wget-busybox-docker` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `python-requests-default` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `python-requests-default` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `python-requests-default` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `python-requests-spoofed` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `python-requests-spoofed` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `python-requests-spoofed` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `python-httpx-h2-chrome` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `python-httpx-h2-chrome` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `python-httpx-h2-chrome` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `go-nethttp-spoofed` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `go-nethttp-spoofed` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `go-nethttp-spoofed` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `node-fetch-default` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `node-fetch-default` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `node-fetch-default` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `node-fetch-spoofed` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `node-fetch-spoofed` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `node-fetch-spoofed` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `axios-default` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `axios-default` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `axios-default` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `puppeteer-headless-shell` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `puppeteer-headless-shell` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `puppeteer-headless-shell` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-chromium-headless` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-chromium-headless` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-chromium-headless` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-chromium-stealth-lite` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-chromium-stealth-lite` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-chromium-stealth-lite` | bot | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-firefox-headless` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-firefox-headless` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-firefox-headless` | bot | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-aws` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-aws` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-aws` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-gcp` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-gcp` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-gcp` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-azure` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-azure` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-azure` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-hetzner` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-hetzner` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-hetzner` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-digitalocean` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-digitalocean` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-digitalocean` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-tor-exit` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-tor-exit` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-tor-exit` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-googlebot-verified` | verified agent | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-googlebot-verified` | verified agent | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-googlebot-verified` | verified agent | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-aws-googlebot-ua` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-aws-googlebot-ua` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-aws-googlebot-ua` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `puppeteer-stealth-headless` | bot | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `puppeteer-stealth-headless` | bot | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `puppeteer-stealth-headless` | bot | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-stealth-headless` | bot | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-stealth-headless` | bot | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-stealth-headless` | bot | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-webkit-headless` | bot | strict-invisible | 5 | 0 | 0 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `playwright-webkit-headless` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-webkit-headless` | bot | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `curl-impersonate` | bot | strict-invisible | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 |
| `curl-impersonate` | bot | balanced-invisible | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 4 | 0 | 0 | 0 | 1 |
| `curl-impersonate` | bot | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `sensor-forge` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `sensor-forge` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `sensor-forge` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `sensor-replay` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `sensor-replay` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `sensor-replay` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

## Per-profile rates and top signals

| profile | label | expected | result | top 5 signals (cases fired) |
| --- | --- | --- | --- | --- |
| `curl-windows` | curl.exe (Windows host) | bot | detected 100.0% (15/15) | l2.ua.automation_tool (15), l1.tls.automation_lib (15) |
| `curl-linux-docker` | curl in container (curlimages/curl) | bot | detected 100.0% (15/15) | l2.ua.automation_tool (15), l1.tls.automation_lib (15) |
| `wget-busybox-docker` | busybox wget in container (alpine) | bot | detected 100.0% (15/15) | l2.ua.automation_tool (15), l1.tls.automation_lib (15) |
| `python-requests-default` | Python requests, default UA | bot | detected 100.0% (15/15) | l2.ua.automation_tool (15), l1.tls.automation_lib (15) |
| `python-requests-spoofed` | Python requests, spoofed Chrome UA | bot | detected 100.0% (15/15) | l1.tls.automation_lib (15), l1.tls.ua_mismatch (15), l2.ch.inconsistent (15), l2.headers.order_mismatch (15), l2.secfetch.missing (15) |
| `python-httpx-h2-chrome` | Python httpx HTTP/2, spoofed Chrome headers | bot | detected 100.0% (15/15) | l1.tls.automation_lib (15), l1.tls.ua_mismatch (15), l2.headers.order_mismatch (15), l2.h2.fingerprint_mismatch (15) |
| `go-nethttp-spoofed` | Go net/http, spoofed Chrome UA | bot | detected 100.0% (15/15) | l1.tls.automation_lib (15), l2.ch.inconsistent (15), l1.tls.ua_mismatch (15), l2.secfetch.missing (15), l2.headers.accept_anomaly (15) |
| `node-fetch-default` | Node fetch, default UA | bot | detected 100.0% (15/15) | l2.ua.automation_tool (15), l1.tls.automation_lib (15) |
| `node-fetch-spoofed` | Node fetch, spoofed Chrome UA | bot | detected 100.0% (15/15) | l1.tls.automation_lib (15), l1.tls.ua_mismatch (15), l2.h2.fingerprint_mismatch (15), l2.ch.inconsistent (15), l2.headers.order_mismatch (15) |
| `axios-default` | axios, default UA | bot | detected 100.0% (15/15) | l2.ua.automation_tool (15), l1.tls.automation_lib (15) |
| `puppeteer-headless-shell` | Puppeteer chrome-headless-shell | bot | detected 100.0% (15/15) | l2.ua.automation_tool (15), l1.tls.browser_match (15) |
| `playwright-chromium-headless` | Playwright Chromium headless (new headless) | bot | detected 100.0% (15/15) | l2.ua.automation_tool (15), l1.tls.browser_match (15) |
| `playwright-chromium-stealth-lite` | Playwright Chromium headless, UA + sec-ch-ua overridden (stealth-lite) | bot | detected 66.7% (10/15) | l1.tls.browser_match (15), l3.auto.webdriver (10), l3.auto.cdp (9), l4.device.bad_history (5) |
| `playwright-firefox-headless` | Playwright Firefox headless | bot | detected 66.7% (10/15) | l1.tls.browser_match (15), l3.auto.webdriver (10) |
| `ip-datacenter-aws` | Chrome-like headers from AWS IP | bot | detected 100.0% (15/15) | l2.h2.fingerprint_mismatch (15), l2.headers.order_mismatch (15), l1.tls.automation_lib (15), l1.asn.datacenter (15), l2.secfetch.missing (15) |
| `ip-datacenter-gcp` | Chrome-like headers from GCP IP | bot | detected 100.0% (15/15) | l2.h2.fingerprint_mismatch (15), l2.headers.order_mismatch (15), l1.tls.automation_lib (15), l1.asn.datacenter (15), l2.secfetch.missing (15) |
| `ip-datacenter-azure` | Chrome-like headers from Azure IP | bot | detected 100.0% (15/15) | l2.h2.fingerprint_mismatch (15), l2.headers.order_mismatch (15), l1.tls.automation_lib (15), l1.asn.datacenter (15), l2.secfetch.missing (15) |
| `ip-datacenter-hetzner` | Chrome-like headers from Hetzner IP | bot | detected 100.0% (15/15) | l2.h2.fingerprint_mismatch (15), l2.headers.order_mismatch (15), l1.tls.automation_lib (15), l1.asn.datacenter (15), l2.secfetch.missing (15) |
| `ip-datacenter-digitalocean` | Chrome-like headers from DigitalOcean IP | bot | detected 100.0% (15/15) | l2.h2.fingerprint_mismatch (15), l2.headers.order_mismatch (15), l1.tls.automation_lib (15), l1.asn.datacenter (15), l2.secfetch.missing (15) |
| `ip-tor-exit` | Chrome-like headers from Tor exit IPs | bot | detected 100.0% (15/15) | l2.h2.fingerprint_mismatch (15), l1.tls.automation_lib (15), l1.ip.tor_exit (15), l2.headers.order_mismatch (15), l1.tls.ua_mismatch (15) |
| `ip-googlebot-verified` | Googlebot UA from Googlebot range (verified agent) | verified agent | reached destination 100.0% (15/15) | l1.tls.automation_lib (15) |
| `ip-aws-googlebot-ua` | Googlebot UA from AWS IP (spoofed crawler) | bot | detected 100.0% (15/15) | l1.agent.claimed_unverified (15), l1.tls.automation_lib (15), l1.asn.datacenter (15), l1.ip.flagged (15) |
| `puppeteer-stealth-headless` | puppeteer-extra + stealth plugin, headless | bot | detected 0.0% (0/15) | l2.headers.order_mismatch (15), l1.tls.browser_match (15), l1.asn.residential (15), l3.auto.cdp (9), l4.hw.implausible (9) |
| `playwright-stealth-headless` | playwright-extra + stealth plugin, headless | bot | detected 0.0% (0/15) | l2.headers.order_mismatch (15), l1.tls.browser_match (15), l1.asn.residential (15), l1.proxy.session_burst (13), l3.auto.cdp (10) |
| `playwright-webkit-headless` | Playwright WebKit headless | bot | detected 64.3% (9/14) | l2.h2.fingerprint_mismatch (14), l2.headers.order_mismatch (14), l1.tls.browser_match (14), l1.asn.residential (14), l3.auto.webdriver (9) |
| `curl-impersonate` | curl_cffi with Chrome TLS/HTTP2 profile (never runs JS) | bot | detected 64.3% (9/14) | l1.tls.browser_match (14), l1.asn.residential (14), l1.proxy.fp_diversity (3) |
| `sensor-forge` | HTTP client posting a forged clean-Chrome payload encrypted with the page key | bot | detected 100.0% (15/15) | l1.tls.automation_lib (15), l2.headers.order_mismatch (15), l1.tls.ua_mismatch (15), l1.asn.residential (15), l1.tls.legacy (15) |
| `sensor-replay` | HTTP client replaying a captured envelope/ticket | bot | detected 100.0% (15/15) | l1.tls.automation_lib (10), l2.headers.order_mismatch (10), l1.tls.ua_mismatch (10), l1.asn.residential (10), l1.tls.legacy (10) |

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
