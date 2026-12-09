# Bot-vs-human test matrix

Run `ca1a84` started 2026-11-28T20:36:46.235Z; edge `https://localhost:8443`; n=5 per profile x scenario.

## Summary

- Bot detection rate (bot did not reach destination/targeted): **88.5% (475/537)**
- Human false-positive rate, real non-automated browsers (anything except destination/targeted): **n/a**
- Invisible-challenge pass rate (CHALLENGE ended at destination): all 100.0% (4/4); humans n/a
- Verified agents reaching the real destination: 100.0% (20/20)
- Unresolved (stuck at sensor page, never completed): **10**; client/edge errors (excluded from rates): 3
- Sensor round trip, browsers (sensor page response -> destination): n=5, p50 561 ms, p95 675 ms - FAIL (target < 500 ms p50); every run uses a cold temp profile (GPU/process warm-up included), so this is an upper bound
- Whitelist propagation: 0.5 s (limit 30 s) - PASS - before: DECEIVE

## Human false positives by class and IP class

| class | ip class | n | FP | stuck at sensor |
| --- | --- | --- | --- | --- |

## Detection rate per bot category

| category | n | detected | rate |
| --- | --- | --- | --- |
| datacenter_ip | 100 | 100 | 100.0% (100/100) |
| headless_browser | 78 | 60 | 76.9% (60/78) |
| http_library | 60 | 60 | 100.0% (60/60) |
| http_tool | 60 | 60 | 100.0% (60/60) |
| sensor_forgery | 40 | 40 | 100.0% (40/40) |
| spoofed_agent | 20 | 20 | 100.0% (20/20) |
| spoofed_ua_library | 80 | 80 | 100.0% (80/80) |
| stealth_automation | 39 | 15 | 38.5% (15/39) |
| stealth_headless | 20 | 10 | 50.0% (10/20) |
| tls_impersonation | 20 | 10 | 50.0% (10/20) |
| tor | 20 | 20 | 100.0% (20/20) |

## Caught by layer (bots, dev decisions)

"phase 1:Lx" = decided at the request phase (decisive layer = most positive points); "sensor:Lx" = decided after the sensor phase; "unresolved" = never completed the sensor (no JS / non-browser).

| profile | expected layer | n | detected | caught by | top signals |
| --- | --- | --- | --- | --- | --- |
| `curl-windows` | - | 20 | 20 | phase 1:L2 x20 | l1.tls.automation_lib (20), l2.ua.automation_tool (20) |
| `curl-linux-docker` | - | 20 | 20 | phase 1:L2 x20 | l1.tls.automation_lib (20), l2.ua.automation_tool (20) |
| `wget-busybox-docker` | - | 20 | 20 | phase 1:L2 x20 | l1.tls.automation_lib (20), l2.ua.automation_tool (20) |
| `python-requests-default` | - | 20 | 20 | phase 1:L2 x20 | l1.tls.automation_lib (20), l2.ua.automation_tool (20) |
| `python-requests-spoofed` | - | 20 | 20 | phase 1:L1 x20 | l1.tls.automation_lib (20), l1.tls.ua_mismatch (20), l2.ch.inconsistent (20) |
| `python-httpx-h2-chrome` | - | 20 | 20 | phase 1:L1 x20 | l1.tls.automation_lib (20), l1.tls.ua_mismatch (20), l2.headers.order_mismatch (20) |
| `go-nethttp-spoofed` | - | 20 | 20 | phase 1:L2 x20 | l1.tls.automation_lib (20), l1.tls.ua_mismatch (20), l2.ch.inconsistent (20) |
| `node-fetch-default` | - | 20 | 20 | phase 1:L2 x20 | l1.tls.automation_lib (20), l2.ua.automation_tool (20) |
| `node-fetch-spoofed` | - | 20 | 20 | phase 1:L2 x20 | l1.tls.automation_lib (20), l1.tls.ua_mismatch (20), l2.h2.fingerprint_mismatch (20) |
| `axios-default` | - | 20 | 20 | phase 1:L2 x20 | l1.tls.automation_lib (20), l2.ua.automation_tool (20) |
| `puppeteer-headless-shell` | L2/L3 (HeadlessChrome UA; webdriver in sensor) | 20 | 20 | phase 1:L2 x20 | l2.ua.automation_tool (20) |
| `playwright-chromium-headless` | L2/L3 (HeadlessChrome UA at phase 1; webdriver in sensor) | 20 | 20 | phase 1:L2 x20 | l2.ua.automation_tool (20) |
| `playwright-chromium-stealth-lite` | L3 sensor (webdriver / automation globals) | 20 | 10 | sensor:L3 x10 | l3.auto.webdriver (10), l4.device.bad_history (9), l3.auto.cdp (8) |
| `playwright-firefox-headless` | L3 sensor (navigator.webdriver) | 19 | 10 | sensor:L3 x10 | l3.auto.webdriver (10) |
| `ip-datacenter-aws` | - | 20 | 20 | phase 1:L1 x20 | l1.tls.automation_lib (20), l2.h2.fingerprint_mismatch (20), l2.headers.order_mismatch (17) |
| `ip-datacenter-gcp` | - | 20 | 20 | phase 1:L1 x20 | l1.tls.automation_lib (20), l2.h2.fingerprint_mismatch (20), l2.headers.order_mismatch (17) |
| `ip-datacenter-azure` | - | 20 | 20 | phase 1:L1 x20 | l1.tls.automation_lib (20), l2.h2.fingerprint_mismatch (20), l2.headers.order_mismatch (17) |
| `ip-datacenter-hetzner` | - | 20 | 20 | phase 1:L1 x20 | l1.tls.automation_lib (20), l2.h2.fingerprint_mismatch (20), l2.headers.order_mismatch (17) |
| `ip-datacenter-digitalocean` | - | 20 | 20 | phase 1:L1 x20 | l1.tls.automation_lib (20), l2.h2.fingerprint_mismatch (20), l2.headers.order_mismatch (17) |
| `ip-tor-exit` | - | 20 | 20 | phase 1:L1 x20 | l1.tls.automation_lib (20), l2.h2.fingerprint_mismatch (20), l2.headers.order_mismatch (14) |
| `ip-aws-googlebot-ua` | - | 20 | 20 | phase 1:L1 x20 | l1.agent.claimed_unverified (20), l1.asn.datacenter (20), l1.tls.automation_lib (20) |
| `puppeteer-stealth-headless` | L3 sensor (CDP, native tamper, headless artifacts) | 19 | 5 | sensor:L2 x5 | l1.ip.flagged (5), l2.headers.order_mismatch (5), l3.auto.cdp (5) |
| `playwright-stealth-headless` | L3 sensor (CDP, native tamper, headless artifacts) | 20 | 10 | sensor:L4 x10 | l2.headers.order_mismatch (10), l4.device.bad_history (10), l3.auto.cdp (9) |
| `playwright-webkit-headless` | L3 sensor (navigator.webdriver) | 19 | 10 | sensor:L3 x10 | l2.h2.fingerprint_mismatch (10), l3.auto.webdriver (10), l5.platform.impossible (7) |
| `curl-impersonate` | passes L1/L2; caught only as unresolved (never completes the sensor) | 20 | 10 | unresolved (sensor not run) x10 | - |
| `sensor-forge` | L5 cross-layer (TLS fingerprint vs claimed Chrome) + L2 consistency | 20 | 20 | phase 1:L1 x15, sensor:L1 x5 | l1.tls.automation_lib (20), l2.headers.order_mismatch (20), l1.tls.ua_mismatch (17) |
| `sensor-replay` | sensor ticket (single use -> l3.sensor.invalid, VetoBot) | 20 | 20 | phase 1:L1 x15, sensor:L3 x5 | l1.tls.automation_lib (15), l1.tls.ua_mismatch (15), l2.headers.order_mismatch (15) |

## Matrix (profile x scenario)

Columns are final outcomes: destination, targeted, decoy, tarpit, block (403), stuck at sensor page, stuck at M1 challenge, error (client/edge error, excluded from rates). Scenarios: `{mode}-invisible` = sensor auto, `{mode}-sensor-off` = M1 token flow, `{mode}-none` = no challenge (sensor off).

| profile | expected | scenario | n | dest | targeted | decoy | tarpit | block | stuck_sensor | stuck_chal | error |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `curl-windows` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `curl-windows` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `curl-windows` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `curl-windows` | bot | balanced-sensor-off | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `curl-linux-docker` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `curl-linux-docker` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `curl-linux-docker` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `curl-linux-docker` | bot | balanced-sensor-off | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `wget-busybox-docker` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `wget-busybox-docker` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `wget-busybox-docker` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `wget-busybox-docker` | bot | balanced-sensor-off | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `python-requests-default` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `python-requests-default` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `python-requests-default` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `python-requests-default` | bot | balanced-sensor-off | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `python-requests-spoofed` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `python-requests-spoofed` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `python-requests-spoofed` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `python-requests-spoofed` | bot | balanced-sensor-off | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `python-httpx-h2-chrome` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `python-httpx-h2-chrome` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `python-httpx-h2-chrome` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `python-httpx-h2-chrome` | bot | balanced-sensor-off | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `go-nethttp-spoofed` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `go-nethttp-spoofed` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `go-nethttp-spoofed` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `go-nethttp-spoofed` | bot | balanced-sensor-off | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `node-fetch-default` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `node-fetch-default` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `node-fetch-default` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `node-fetch-default` | bot | balanced-sensor-off | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `node-fetch-spoofed` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `node-fetch-spoofed` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `node-fetch-spoofed` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `node-fetch-spoofed` | bot | balanced-sensor-off | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `axios-default` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `axios-default` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `axios-default` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `axios-default` | bot | balanced-sensor-off | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `puppeteer-headless-shell` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `puppeteer-headless-shell` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `puppeteer-headless-shell` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `puppeteer-headless-shell` | bot | balanced-sensor-off | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `playwright-chromium-headless` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `playwright-chromium-headless` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `playwright-chromium-headless` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `playwright-chromium-headless` | bot | balanced-sensor-off | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `playwright-chromium-stealth-lite` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `playwright-chromium-stealth-lite` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `playwright-chromium-stealth-lite` | bot | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-chromium-stealth-lite` | bot | balanced-sensor-off | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-firefox-headless` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `playwright-firefox-headless` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `playwright-firefox-headless` | bot | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-firefox-headless` | bot | balanced-sensor-off | 5 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `ip-datacenter-aws` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-aws` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-aws` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-aws` | bot | balanced-sensor-off | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-gcp` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-gcp` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-gcp` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-gcp` | bot | balanced-sensor-off | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-azure` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-azure` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-azure` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-azure` | bot | balanced-sensor-off | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-hetzner` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-hetzner` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-hetzner` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-hetzner` | bot | balanced-sensor-off | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-digitalocean` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-digitalocean` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-digitalocean` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-digitalocean` | bot | balanced-sensor-off | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `ip-tor-exit` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `ip-tor-exit` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `ip-tor-exit` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `ip-tor-exit` | bot | balanced-sensor-off | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `ip-googlebot-verified` | verified agent | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-googlebot-verified` | verified agent | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-googlebot-verified` | verified agent | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-googlebot-verified` | verified agent | balanced-sensor-off | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-aws-googlebot-ua` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `ip-aws-googlebot-ua` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `ip-aws-googlebot-ua` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `ip-aws-googlebot-ua` | bot | balanced-sensor-off | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `puppeteer-stealth-headless` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `puppeteer-stealth-headless` | bot | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `puppeteer-stealth-headless` | bot | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `puppeteer-stealth-headless` | bot | balanced-sensor-off | 5 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `playwright-stealth-headless` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `playwright-stealth-headless` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `playwright-stealth-headless` | bot | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-stealth-headless` | bot | balanced-sensor-off | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-webkit-headless` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `playwright-webkit-headless` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `playwright-webkit-headless` | bot | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-webkit-headless` | bot | balanced-sensor-off | 5 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `curl-impersonate` | bot | strict-invisible | 5 | 0 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `curl-impersonate` | bot | balanced-invisible | 5 | 0 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `curl-impersonate` | bot | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `curl-impersonate` | bot | balanced-sensor-off | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `sensor-forge` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `sensor-forge` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `sensor-forge` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `sensor-forge` | bot | balanced-sensor-off | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `sensor-replay` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `sensor-replay` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `sensor-replay` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `sensor-replay` | bot | balanced-sensor-off | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |

## Per-profile rates and top signals

| profile | label | expected | result | top 5 signals (cases fired) |
| --- | --- | --- | --- | --- |
| `curl-windows` | curl.exe (Windows host) | bot | detected 100.0% (20/20) | l2.ua.automation_tool (20), l1.tls.automation_lib (20) |
| `curl-linux-docker` | curl in container (curlimages/curl) | bot | detected 100.0% (20/20) | l2.ua.automation_tool (20), l1.tls.automation_lib (20) |
| `wget-busybox-docker` | busybox wget in container (alpine) | bot | detected 100.0% (20/20) | l2.ua.automation_tool (20), l1.tls.automation_lib (20) |
| `python-requests-default` | Python requests, default UA | bot | detected 100.0% (20/20) | l2.ua.automation_tool (20), l1.tls.automation_lib (20) |
| `python-requests-spoofed` | Python requests, spoofed Chrome UA | bot | detected 100.0% (20/20) | l1.tls.automation_lib (20), l1.tls.ua_mismatch (20), l2.ch.inconsistent (20), l2.headers.order_mismatch (20), l2.secfetch.missing (20) |
| `python-httpx-h2-chrome` | Python httpx HTTP/2, spoofed Chrome headers | bot | detected 100.0% (20/20) | l1.tls.automation_lib (20), l1.tls.ua_mismatch (20), l2.headers.order_mismatch (20), l2.h2.fingerprint_mismatch (20) |
| `go-nethttp-spoofed` | Go net/http, spoofed Chrome UA | bot | detected 100.0% (20/20) | l1.tls.automation_lib (20), l2.ch.inconsistent (20), l1.tls.ua_mismatch (20), l2.secfetch.missing (20), l2.headers.accept_anomaly (20) |
| `node-fetch-default` | Node fetch, default UA | bot | detected 100.0% (20/20) | l2.ua.automation_tool (20), l1.tls.automation_lib (20) |
| `node-fetch-spoofed` | Node fetch, spoofed Chrome UA | bot | detected 100.0% (20/20) | l1.tls.automation_lib (20), l1.tls.ua_mismatch (20), l2.h2.fingerprint_mismatch (20), l2.ch.inconsistent (20), l2.headers.order_mismatch (20) |
| `axios-default` | axios, default UA | bot | detected 100.0% (20/20) | l2.ua.automation_tool (20), l1.tls.automation_lib (20) |
| `puppeteer-headless-shell` | Puppeteer chrome-headless-shell | bot | detected 100.0% (20/20) | l2.ua.automation_tool (20), l1.tls.browser_match (20) |
| `playwright-chromium-headless` | Playwright Chromium headless (new headless) | bot | detected 100.0% (20/20) | l2.ua.automation_tool (20), l1.tls.browser_match (20) |
| `playwright-chromium-stealth-lite` | Playwright Chromium headless, UA + sec-ch-ua overridden (stealth-lite) | bot | detected 50.0% (10/20) | l1.tls.browser_match (20), l3.auto.webdriver (10), l4.device.bad_history (9), l3.auto.cdp (8) |
| `playwright-firefox-headless` | Playwright Firefox headless | bot | detected 52.6% (10/19) | l1.tls.browser_match (19), l3.auto.webdriver (10) |
| `ip-datacenter-aws` | Chrome-like headers from AWS IP | bot | detected 100.0% (20/20) | l2.h2.fingerprint_mismatch (20), l2.headers.order_mismatch (20), l1.tls.automation_lib (20), l1.asn.datacenter (20), l2.secfetch.missing (20) |
| `ip-datacenter-gcp` | Chrome-like headers from GCP IP | bot | detected 100.0% (20/20) | l2.h2.fingerprint_mismatch (20), l2.headers.order_mismatch (20), l1.tls.automation_lib (20), l1.asn.datacenter (20), l2.secfetch.missing (20) |
| `ip-datacenter-azure` | Chrome-like headers from Azure IP | bot | detected 100.0% (20/20) | l2.h2.fingerprint_mismatch (20), l2.headers.order_mismatch (20), l1.tls.automation_lib (20), l1.asn.datacenter (20), l2.secfetch.missing (20) |
| `ip-datacenter-hetzner` | Chrome-like headers from Hetzner IP | bot | detected 100.0% (20/20) | l2.h2.fingerprint_mismatch (20), l2.headers.order_mismatch (20), l1.tls.automation_lib (20), l1.asn.datacenter (20), l2.secfetch.missing (20) |
| `ip-datacenter-digitalocean` | Chrome-like headers from DigitalOcean IP | bot | detected 100.0% (20/20) | l2.h2.fingerprint_mismatch (20), l2.headers.order_mismatch (20), l1.tls.automation_lib (20), l1.asn.datacenter (20), l2.secfetch.missing (20) |
| `ip-tor-exit` | Chrome-like headers from Tor exit IPs | bot | detected 100.0% (20/20) | l2.h2.fingerprint_mismatch (20), l1.tls.automation_lib (20), l1.ip.tor_exit (20), l2.headers.order_mismatch (20), l2.secfetch.missing (20) |
| `ip-googlebot-verified` | Googlebot UA from Googlebot range (verified agent) | verified agent | reached destination 100.0% (20/20) | l1.tls.automation_lib (20) |
| `ip-aws-googlebot-ua` | Googlebot UA from AWS IP (spoofed crawler) | bot | detected 100.0% (20/20) | l1.agent.claimed_unverified (20), l1.tls.automation_lib (20), l1.asn.datacenter (20), l1.ip.flagged (20), l1.proxy.session_burst (4) |
| `puppeteer-stealth-headless` | puppeteer-extra + stealth plugin, headless | bot | detected 26.3% (5/19) | l2.headers.order_mismatch (19), l1.ip.flagged (19), l1.tls.browser_match (19), l1.asn.residential (19), l3.auto.cdp (10) |
| `playwright-stealth-headless` | playwright-extra + stealth plugin, headless | bot | detected 50.0% (10/20) | l2.headers.order_mismatch (20), l1.ip.flagged (20), l1.tls.browser_match (20), l1.asn.residential (20), l4.device.bad_history (10) |
| `playwright-webkit-headless` | Playwright WebKit headless | bot | detected 52.6% (10/19) | l2.h2.fingerprint_mismatch (19), l1.ip.flagged (19), l2.headers.order_mismatch (19), l1.tls.browser_match (19), l1.asn.residential (19) |
| `curl-impersonate` | curl_cffi with Chrome TLS/HTTP2 profile (never runs JS) | bot | detected 50.0% (10/20) | l1.tls.browser_match (20), l1.asn.residential (20), l1.ip.flagged (2) |
| `sensor-forge` | HTTP client posting a forged clean-Chrome payload encrypted with the page key | bot | detected 100.0% (20/20) | l1.tls.automation_lib (20), l2.headers.order_mismatch (20), l1.tls.ua_mismatch (20), l1.asn.residential (20), l1.tls.legacy (20) |
| `sensor-replay` | HTTP client replaying a captured envelope/ticket | bot | detected 100.0% (20/20) | l2.headers.order_mismatch (15), l1.tls.automation_lib (15), l1.tls.ua_mismatch (15), l1.ip.flagged (15), l1.asn.residential (15) |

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
