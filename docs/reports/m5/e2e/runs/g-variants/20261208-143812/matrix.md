# Bot-vs-human test matrix

Run `85ab21` started 2026-12-08T13:38:12.133Z; edge `https://localhost:8443`; n=5 per profile x scenario.

## Summary

- Bot detection rate (bot did not reach destination/targeted): **n/a**
- Human false-positive rate, real non-automated browsers (anything except destination/targeted): **0.0% (0/66)**
  - normally launched: 0.0% (0/36)
  - privacy (InPrivate/Incognito, tracking prevention, RFP, Brave): 0.0% (0/18)
  - JavaScript disabled: 0.0% (0/12)
- Invisible-challenge pass rate (CHALLENGE ended at destination): all n/a; humans n/a
- Verified agents reaching the real destination: n/a
- Unresolved (stuck at the sensor page, a PoW page or a puzzle page, never completed): **0** (sensor 0, PoW 0, puzzle 0); client/edge errors (excluded from rates): 0
- Harness artefact (fix-list 20): `l4.device.many_ips` fired on 13 of 66 human runs - one physical machine simulates several IPs; these runs are tagged here, not counted as a detection weakness.
- Sensor round trip, browsers (sensor page response -> destination): n=54, p50 1089 ms, p95 1626 ms - FAIL (target < 500 ms p50); every run uses a cold temp profile (GPU/process warm-up included), so this is an upper bound
- Whitelist propagation: not run (skipped (--skip-whitelist))

## Human false positives by class and IP class

| class | ip class | n | FP | stuck at sensor |
| --- | --- | --- | --- | --- |
| nojs | residential | 12 | 0.0% (0/12) | 0 |
| normal | residential | 36 | 0.0% (0/36) | 0 |
| privacy | residential | 18 | 0.0% (0/18) | 0 |

## Detection rate per bot category

| category | n | detected | rate |
| --- | --- | --- | --- |

## Caught by layer (bots, dev decisions)

"phase 1:Lx" = decided at the request phase (decisive layer = most positive points); "sensor:Lx" = decided after the sensor phase; "unresolved" = never completed the sensor (no JS / non-browser).

Phases: "phase 1" (request), "sensor", "challenge" (PoW / puzzle verification, L6/L7); layers L1-L8 and ML (`ml.model`). "Caught in M2?" is the M2 edge's result for the same class (m2-report section 4; `n/a` = M3-only feature).

| profile | expected layer | n | detected | caught by | top signals | caught in M2? |
| --- | --- | --- | --- | --- | --- | --- |

## Matrix (profile x scenario)

Columns are final outcomes: destination, targeted, decoy, gen_decoy (the edge's generated decoy page), tarpit, block (403), stuck at the sensor / PoW / puzzle page, stuck at the M1 challenge, error (client/edge error, excluded from rates). Scenarios: `{mode}-invisible` = sensor auto, `{mode}-sensor-off` = M1 token flow, `{mode}-none` = no challenge (sensor off); `m3-...` = M3 scenarios (README).

| profile | expected | scenario | n | dest | targeted | decoy | gen_decoy | tarpit | block | stuck_sensor | stuck_pow | stuck_puzzle | stuck_chal | error |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `human-edge-de-ch-resi` | human | balanced-invisible | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-de-ch-resi` | human | m3-strict-pow | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-de-ch-resi` | human | balanced-invisible | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-de-ch-resi` | human | m3-strict-pow | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-dark-resi` | human | balanced-invisible | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-dark-resi` | human | m3-strict-pow | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-dark-resi` | human | balanced-invisible | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-dark-resi` | human | m3-strict-pow | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-small-resi` | human | balanced-invisible | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-small-resi` | human | m3-strict-pow | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-small-resi` | human | balanced-invisible | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-small-resi` | human | m3-strict-pow | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-private-resi` | human (privacy) | balanced-invisible | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-private-resi` | human (privacy) | m3-strict-pow | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-private-resi` | human (privacy) | balanced-invisible | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-private-resi` | human (privacy) | m3-strict-pow | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-tracking-strict-resi` | human (privacy) | balanced-invisible | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-tracking-strict-resi` | human (privacy) | m3-strict-pow | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-nojs-resi` | human (nojs) | balanced-invisible | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-nojs-resi` | human (nojs) | m3-strict-pow | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-nojs-resi` | human (nojs) | balanced-invisible | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-nojs-resi` | human (nojs) | m3-strict-pow | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

## Per-profile rates and top signals

| profile | label | expected | result | top 5 signals (cases fired) |
| --- | --- | --- | --- | --- |
| `human-edge-de-ch-resi` | Microsoft Edge, --lang=de-CH, residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/6); invisible-challenge pass n/a | l1.tls.browser_match (6), l1.asn.residential (6), l5.lang.geo_mismatch (3), l4.device.many_ips (1) |
| `human-chrome-de-ch-resi` | Google Chrome, --lang=de-CH, residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/6); invisible-challenge pass n/a | l1.tls.browser_match (6), l1.asn.residential (6), l5.lang.geo_mismatch (5) |
| `human-edge-dark-resi` | Microsoft Edge, dark mode, residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/6); invisible-challenge pass n/a | l1.tls.browser_match (6), l1.asn.residential (6), l4.device.many_ips (4), l1.proxy.session_burst (1) |
| `human-chrome-dark-resi` | Google Chrome, dark mode, residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/6); invisible-challenge pass n/a | l1.tls.browser_match (6), l1.asn.residential (6), l1.proxy.session_burst (4) |
| `human-edge-small-resi` | Microsoft Edge, small window, residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/6); invisible-challenge pass n/a | l1.tls.browser_match (6), l1.asn.residential (6), l4.device.many_ips (2), l1.proxy.session_burst (1) |
| `human-chrome-small-resi` | Google Chrome, small window, residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/6); invisible-challenge pass n/a | l1.tls.browser_match (6), l1.asn.residential (6), l8.nav.uniform_timing (2) |
| `human-edge-private-resi` | Microsoft Edge, InPrivate/Incognito, residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/6); invisible-challenge pass n/a | l1.tls.browser_match (6), l1.asn.residential (6), l4.device.many_ips (3), l8.nav.uniform_timing (2) |
| `human-chrome-private-resi` | Google Chrome, InPrivate/Incognito, residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/6); invisible-challenge pass n/a | l1.tls.browser_match (6), l1.asn.residential (6), l8.nav.uniform_timing (2), l1.proxy.session_burst (1) |
| `human-edge-tracking-strict-resi` | Microsoft Edge, strict tracking prevention (prefs, best effort), residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/6); invisible-challenge pass n/a | l1.tls.browser_match (6), l1.asn.residential (6), l1.proxy.session_burst (4), l4.device.many_ips (3), l8.nav.uniform_timing (2) |
| `human-edge-nojs-resi` | Microsoft Edge, JavaScript disabled, residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/6); invisible-challenge pass n/a | l3.sensor.no_js (6), l2.ch.inconsistent (6), l1.tls.browser_match (6), l1.asn.residential (5), l1.proxy.session_burst (3) |
| `human-chrome-nojs-resi` | Google Chrome, JavaScript disabled, residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/6); invisible-challenge pass n/a | l3.sensor.no_js (6), l2.ch.inconsistent (6), l1.tls.browser_match (6), l1.asn.residential (6), l1.proxy.session_burst (4) |

## Environment notes

- node v26.7.0 on win32/x64; redis redis://localhost:6379/0
- Headed run (--allow-headed): 66 headed cases, estimated 17 min.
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
- Harness artefact (fix-list 20): the simulated IPs of ONE physical machine can fire l4.device.many_ips on human runs; M3 human scenarios pin one IP per profile and the report counts the signal.
- Harness humans produce little or no input (no real mouse/keyboard, a window the user is not touching): absence of input must never be suspicious, so L6 human-side evidence comes from the headed batch and the Apple check, not from this matrix.
