# Bot-vs-human test matrix

Run `4cc2d0` started 2026-11-29T07:40:43.370Z; edge `https://localhost:8443`; n=5 per profile x scenario.

## Summary

- Bot detection rate (bot did not reach destination/targeted): **57.6% (193/335)**
- Human false-positive rate, real non-automated browsers (anything except destination/targeted): **n/a**
- Automation-labelled scripted humans (Playwright flags; expected to be DETECTED in M2): detected 49.4% (39/79)
- Invisible-challenge pass rate (CHALLENGE ended at destination): all 100.0% (9/9); humans n/a
- Verified agents reaching the real destination: n/a
- Unresolved (stuck at sensor page, never completed): **10**; client/edge errors (excluded from rates): 6
- Sensor round trip, browsers (sensor page response -> destination): n=34, p50 741 ms, p95 1040 ms - FAIL (target < 500 ms p50); every run uses a cold temp profile (GPU/process warm-up included), so this is an upper bound
- Whitelist propagation: not run (skipped (--skip-whitelist))

## Human false positives by class and IP class

| class | ip class | n | FP | stuck at sensor |
| --- | --- | --- | --- | --- |

## Detection rate per bot category

| category | n | detected | rate |
| --- | --- | --- | --- |
| antidetect | 19 | 1 | 5.3% (1/19) |
| datacenter_browser | 20 | 10 | 50.0% (10/20) |
| geo_spoof | 19 | 19 | 100.0% (19/19) |
| headless_browser | 99 | 70 | 70.7% (70/99) |
| sensor_forgery | 40 | 40 | 100.0% (40/40) |
| spoofed_device | 20 | 20 | 100.0% (20/20) |
| stealth_automation | 78 | 13 | 16.7% (13/78) |
| stealth_headless | 20 | 10 | 50.0% (10/20) |
| tls_impersonation | 20 | 10 | 50.0% (10/20) |

## Caught by layer (bots, dev decisions)

"phase 1:Lx" = decided at the request phase (decisive layer = most positive points); "sensor:Lx" = decided after the sensor phase; "unresolved" = never completed the sensor (no JS / non-browser).

| profile | expected layer | n | detected | caught by | top signals |
| --- | --- | --- | --- | --- | --- |
| `puppeteer-headless-shell` | L2/L3 (HeadlessChrome UA; webdriver in sensor) | 20 | 20 | phase 1:L2 x20 | l2.ua.automation_tool (20) |
| `playwright-chromium-headless` | L2/L3 (HeadlessChrome UA at phase 1; webdriver in sensor) | 20 | 20 | phase 1:L2 x20 | l2.ua.automation_tool (20) |
| `playwright-chromium-stealth-lite` | L3 sensor (webdriver / automation globals) | 20 | 10 | sensor:L3 x10 | l3.auto.cdp (10), l3.auto.webdriver (10), l4.device.bad_history (7) |
| `playwright-firefox-headless` | L3 sensor (navigator.webdriver) | 20 | 10 | sensor:L3 x10 | l3.auto.webdriver (10) |
| `browser-datacenter-ip` | L1 datacenter ASN + L3 sensor | 20 | 10 | sensor:L3 x10 | l1.asn.datacenter (10), l3.auto.webdriver (10), l4.device.bad_history (8) |
| `puppeteer-stealth-headless` | L3 sensor (CDP, native tamper, headless artifacts) | 20 | 5 | sensor:L2 x5 | l1.ip.flagged (5), l2.headers.order_mismatch (5), l3.auto.cdp (5) |
| `puppeteer-stealth-headed` | L3 sensor (CDP side effects, native tamper) | 19 | 0 | - | - |
| `playwright-stealth-headless` | L3 sensor (CDP, native tamper, headless artifacts) | 20 | 8 | sensor:L4 x5, sensor:L2 x3 | l2.headers.order_mismatch (8), l3.auto.cdp (7), l4.device.bad_history (5) |
| `playwright-stealth-headed` | L3 sensor (CDP side effects, native tamper) | 19 | 0 | - | - |
| `playwright-webkit-headless` | L3 sensor (navigator.webdriver) | 19 | 10 | sensor:L3 x10 | l2.h2.fingerprint_mismatch (10), l3.auto.webdriver (10), l5.platform.impossible (9) |
| `playwright-chromium-headed` | L3 sensor (navigator.webdriver, __playwright globals) | 20 | 10 | sensor:L3 x10 | l1.ip.flagged (10), l3.auto.cdp (10), l3.auto.webdriver (10) |
| `antidetect-noise` | L4 canvas noise + L3 native tamper | 19 | 1 | sensor:L3 x1 | l1.ip.flagged (1), l3.auto.cdp (1), l4.device.bad_history (1) |
| `ua-spoof-iphone-on-desktop` | L5 consistency (UA vs platform / uaData / touch) | 20 | 20 | phase 1:L2 x20 | l1.tls.ua_mismatch (20), l2.ch.inconsistent (20), l2.h2.fingerprint_mismatch (20) |
| `tz-lang-spoof` | L1 datacenter ASN + L5 (timezone/language vs IP and headers) | 19 | 19 | phase 1:L1 x15, sensor:L1 x4 | l1.asn.datacenter (19), l1.ip.flagged (19), l2.headers.order_mismatch (19) |
| `curl-impersonate` | passes L1/L2; caught only as unresolved (never completes the sensor) | 20 | 10 | unresolved (sensor not run) x10 | - |
| `sensor-forge` | L5 cross-layer (TLS fingerprint vs claimed Chrome) + L2 consistency | 20 | 20 | phase 1:L1 x15, sensor:L1 x5 | l1.tls.automation_lib (20), l2.headers.order_mismatch (20), l1.tls.ua_mismatch (15) |
| `sensor-replay` | sensor ticket (single use -> l3.sensor.invalid, VetoBot) | 20 | 20 | phase 1:L1 x15, sensor:L3 x5 | l1.tls.automation_lib (15), l1.tls.ua_mismatch (15), l2.headers.order_mismatch (15) |

## Matrix (profile x scenario)

Columns are final outcomes: destination, targeted, decoy, tarpit, block (403), stuck at sensor page, stuck at M1 challenge, error (client/edge error, excluded from rates). Scenarios: `{mode}-invisible` = sensor auto, `{mode}-sensor-off` = M1 token flow, `{mode}-none` = no challenge (sensor off).

| profile | expected | scenario | n | dest | targeted | decoy | tarpit | block | stuck_sensor | stuck_chal | error |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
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
| `playwright-firefox-headless` | bot | balanced-sensor-off | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-chromium-headed` | human (automation) | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-chromium-headed` | human (automation) | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-chromium-headed` | human (automation) | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-chromium-headed` | human (automation) | balanced-sensor-off | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-firefox-headed` | human (automation) | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-firefox-headed` | human (automation) | balanced-invisible | 5 | 0 | 0 | 4 | 0 | 0 | 0 | 0 | 1 |
| `human-scripted-firefox-headed` | human (automation) | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-firefox-headed` | human (automation) | balanced-sensor-off | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-chromium-residential-ip` | human (automation) | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-chromium-residential-ip` | human (automation) | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-chromium-residential-ip` | human (automation) | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-chromium-residential-ip` | human (automation) | balanced-sensor-off | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-chromium-mobile-ip` | human (automation) | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-chromium-mobile-ip` | human (automation) | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-chromium-mobile-ip` | human (automation) | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-chromium-mobile-ip` | human (automation) | balanced-sensor-off | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `browser-datacenter-ip` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `browser-datacenter-ip` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `browser-datacenter-ip` | bot | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `browser-datacenter-ip` | bot | balanced-sensor-off | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `puppeteer-stealth-headless` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `puppeteer-stealth-headless` | bot | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `puppeteer-stealth-headless` | bot | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `puppeteer-stealth-headless` | bot | balanced-sensor-off | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `puppeteer-stealth-headed` | bot | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `puppeteer-stealth-headed` | bot | balanced-invisible | 5 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `puppeteer-stealth-headed` | bot | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `puppeteer-stealth-headed` | bot | balanced-sensor-off | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-stealth-headless` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `playwright-stealth-headless` | bot | balanced-invisible | 5 | 2 | 0 | 3 | 0 | 0 | 0 | 0 | 0 |
| `playwright-stealth-headless` | bot | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-stealth-headless` | bot | balanced-sensor-off | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-stealth-headed` | bot | strict-invisible | 5 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `playwright-stealth-headed` | bot | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-stealth-headed` | bot | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-stealth-headed` | bot | balanced-sensor-off | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-webkit-headless` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `playwright-webkit-headless` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `playwright-webkit-headless` | bot | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-webkit-headless` | bot | balanced-sensor-off | 5 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `playwright-chromium-headed` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `playwright-chromium-headed` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `playwright-chromium-headed` | bot | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-chromium-headed` | bot | balanced-sensor-off | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `antidetect-noise` | bot | strict-invisible | 5 | 4 | 0 | 1 | 0 | 0 | 0 | 0 | 0 |
| `antidetect-noise` | bot | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `antidetect-noise` | bot | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `antidetect-noise` | bot | balanced-sensor-off | 5 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `ua-spoof-iphone-on-desktop` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `ua-spoof-iphone-on-desktop` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `ua-spoof-iphone-on-desktop` | bot | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `ua-spoof-iphone-on-desktop` | bot | balanced-sensor-off | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `tz-lang-spoof` | bot | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `tz-lang-spoof` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `tz-lang-spoof` | bot | permissive-invisible | 5 | 0 | 0 | 4 | 0 | 0 | 0 | 0 | 1 |
| `tz-lang-spoof` | bot | balanced-sensor-off | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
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
| `puppeteer-headless-shell` | Puppeteer chrome-headless-shell | bot | detected 100.0% (20/20) | l2.ua.automation_tool (20), l1.tls.browser_match (20) |
| `playwright-chromium-headless` | Playwright Chromium headless (new headless) | bot | detected 100.0% (20/20) | l2.ua.automation_tool (20), l1.tls.browser_match (20) |
| `playwright-chromium-stealth-lite` | Playwright Chromium headless, UA + sec-ch-ua overridden (stealth-lite) | bot | detected 50.0% (10/20) | l1.tls.browser_match (20), l3.auto.webdriver (10), l3.auto.cdp (10), l4.device.bad_history (7) |
| `playwright-firefox-headless` | Playwright Firefox headless | bot | detected 50.0% (10/20) | l1.tls.browser_match (20), l3.auto.webdriver (10) |
| `human-scripted-chromium-headed` | Playwright headed Chromium, landing page + human-like mouse (human_scripted) | human | FP 50.0% (10/20); invisible-challenge pass n/a | l1.tls.browser_match (20), l3.auto.webdriver (10), l3.auto.cdp (10), l4.device.bad_history (3) |
| `human-scripted-firefox-headed` | Playwright headed Firefox, landing page + human-like mouse (human_scripted) | human | FP 47.4% (9/19); invisible-challenge pass n/a | l1.tls.browser_match (19), l3.auto.webdriver (9) |
| `human-scripted-chromium-residential-ip` | Playwright headed Chromium (real browser fingerprint) from residential ISP IPs (human_scripted) | human | FP 50.0% (10/20); invisible-challenge pass n/a | l1.ip.flagged (20), l1.tls.browser_match (20), l1.asn.residential (20), l3.auto.webdriver (10), l4.device.bad_history (6) |
| `human-scripted-chromium-mobile-ip` | Playwright headed Chromium (real browser fingerprint) from mobile carrier IPs (human_scripted) | human | FP 50.0% (10/20); invisible-challenge pass n/a | l1.asn.mobile (20), l1.tls.browser_match (20), l3.auto.webdriver (10), l3.auto.cdp (10), l4.device.bad_history (9) |
| `browser-datacenter-ip` | Playwright headed Chromium (real browser fingerprint, human-like) from datacenter IPs: scraper with a real browser | bot | detected 50.0% (10/20) | l1.asn.datacenter (20), l1.tls.browser_match (20), l1.ip.flagged (15), l3.auto.webdriver (10), l4.device.bad_history (8) |
| `puppeteer-stealth-headless` | puppeteer-extra + stealth plugin, headless | bot | detected 25.0% (5/20) | l2.headers.order_mismatch (20), l1.ip.flagged (20), l1.tls.browser_match (20), l1.asn.residential (20), l4.hw.implausible (10) |
| `puppeteer-stealth-headed` | puppeteer-extra + stealth plugin, headed | bot | detected 0.0% (0/19) | l1.ip.flagged (19), l1.tls.browser_match (19), l1.asn.residential (19), l3.auto.cdp (9), l5.lang.geo_mismatch (1) |
| `playwright-stealth-headless` | playwright-extra + stealth plugin, headless | bot | detected 40.0% (8/20) | l2.headers.order_mismatch (20), l1.ip.flagged (20), l1.tls.browser_match (20), l1.asn.residential (20), l3.tamper.native (10) |
| `playwright-stealth-headed` | playwright-extra + stealth plugin, headed | bot | detected 0.0% (0/19) | l1.ip.flagged (19), l1.tls.browser_match (19), l1.asn.residential (19), l3.auto.cdp (8), l5.lang.geo_mismatch (2) |
| `playwright-webkit-headless` | Playwright WebKit headless | bot | detected 52.6% (10/19) | l2.h2.fingerprint_mismatch (19), l1.ip.flagged (19), l2.headers.order_mismatch (19), l1.tls.browser_match (19), l1.asn.residential (19) |
| `playwright-chromium-headed` | Playwright Chromium headed, direct navigation (automation flags) | bot | detected 50.0% (10/20) | l1.ip.flagged (20), l1.tls.browser_match (20), l1.asn.residential (20), l3.auto.webdriver (10), l3.auto.cdp (10) |
| `antidetect-noise` | Headed Chromium + canvas/audio noise and patched navigator (anti-detect imitation) | bot | detected 5.3% (1/19) | l1.ip.flagged (19), l1.tls.browser_match (19), l1.asn.residential (19), l3.tamper.native (10), l3.auto.cdp (8) |
| `ua-spoof-iphone-on-desktop` | Desktop Chromium with iPhone UA + viewport | bot | detected 100.0% (20/20) | l2.h2.fingerprint_mismatch (20), l2.ch.inconsistent (20), l1.tls.ua_mismatch (20), l1.ip.flagged (20), l2.headers.order_mismatch (20) |
| `tz-lang-spoof` | Datacenter IP + browser tz/locale of another country + mismatching Accept-Language | bot | detected 100.0% (19/19) | l1.asn.datacenter (19), l2.headers.order_mismatch (19), l1.ip.flagged (19), l1.tls.browser_match (19), l3.auto.cdp (4) |
| `curl-impersonate` | curl_cffi with Chrome TLS/HTTP2 profile (never runs JS) | bot | detected 50.0% (10/20) | l1.tls.browser_match (20), l1.asn.residential (17), l1.ip.flagged (2) |
| `sensor-forge` | HTTP client posting a forged clean-Chrome payload encrypted with the page key | bot | detected 100.0% (20/20) | l1.tls.automation_lib (20), l2.headers.order_mismatch (20), l1.tls.ua_mismatch (20), l1.asn.residential (20), l1.tls.legacy (20) |
| `sensor-replay` | HTTP client replaying a captured envelope/ticket | bot | detected 100.0% (20/20) | l2.headers.order_mismatch (15), l1.tls.automation_lib (15), l1.tls.ua_mismatch (15), l1.ip.flagged (15), l1.asn.residential (15) |

## Environment notes

- node v26.7.0 on win32/x64; redis redis://localhost:6379/0
- Skipped profiles:
  - `selenium-chrome-headless`: python module selenium missing (npm run setup)
  - `selenium-chrome-headed`: python module selenium missing (npm run setup)
  - `undetected-chromedriver`: undetected-chromedriver not installed (optional, GPL-3.0; `npm run setup -w testing/harness -- --with-uc`)
- IP profile aws (AWS eu-central-1, datacenter): 3 IPs from fallback list verified against dbip-asn-lite.mmdb
- IP profile gcp (Google Cloud, datacenter): 3 IPs from fallback list verified against dbip-asn-lite.mmdb
- IP profile azure (Microsoft Azure, datacenter): 3 IPs from fallback list verified against dbip-asn-lite.mmdb
- IP profile hetzner (Hetzner, datacenter): 3 IPs from fallback list verified against dbip-asn-lite.mmdb
- IP profile digitalocean (DigitalOcean, datacenter): 3 IPs from fallback list verified against dbip-asn-lite.mmdb
- IP profile comcast (Comcast (US cable), residential): 2 IPs from fallback list verified against dbip-asn-lite.mmdb
- IP profile swisscom (Swisscom (CH), residential): 2 IPs from fallback list verified against dbip-asn-lite.mmdb
- IP profile dtag (Deutsche Telekom (DE), residential): 2 IPs from fallback list verified against dbip-asn-lite.mmdb
- IP profile orange (Orange (FR), residential): 1 IPs from fallback list verified against dbip-asn-lite.mmdb
- IP profile tmobile (T-Mobile US (mobile), mobile): 2 IPs from fallback list verified against dbip-asn-lite.mmdb
- IP profile verizon (Verizon Wireless (mobile), mobile): 2 IPs from fallback list verified against dbip-asn-lite.mmdb
- IP profile tor (Tor exit (fallback list), tor): 5 IPs from data/feeds/tor*.txt
- IP profile googlebot (Googlebot published range, googlebot): 3 IPs from documented fallback list
