# Bot-vs-human test matrix

Run `949253` started 2026-12-08T13:20:29.228Z; edge `https://localhost:8443`; n=5 per profile x scenario.

## Summary

- Bot detection rate (bot did not reach destination/targeted): **n/a**
- Human false-positive rate, real non-automated browsers (anything except destination/targeted): **1.7% (1/60)**
  - normally launched: 2.0% (1/50)
  - privacy (InPrivate/Incognito, tracking prevention, RFP, Brave): 0.0% (0/10)
- Invisible-challenge pass rate (CHALLENGE ended at destination): all 0.0% (0/1); humans 0.0% (0/1)
- Verified agents reaching the real destination: n/a
- Unresolved (stuck at the sensor page, a PoW page or a puzzle page, never completed): **1** (sensor 0, PoW 1, puzzle 0); client/edge errors (excluded from rates): 0
- PoW / puzzle challenge pass rate (served a challenge page, ended at the destination): all 96.9% (31/32); humans 96.9% (31/32); bots n/a
- Human escalation rate (humans served a PoW or puzzle page): 53.3% (32/60) - friction, never a block (16.1); puzzle shown to humans: 0.0% (0/60)
- PoW solve time (server pow_ms, else client-measured): n=31, p50 1048 ms, p95 6776 ms, min 217 ms, max 10745 ms - above the 1.5 s p95 guardrail
- Harness artefact (fix-list 20): `l4.device.many_ips` fired on 0 of 60 human runs - one physical machine simulates several IPs; none observed.
- Sensor round trip, browsers (sensor page response -> destination): n=59, p50 1389 ms, p95 6181 ms - FAIL (target < 500 ms p50); every run uses a cold temp profile (GPU/process warm-up included), so this is an upper bound
- Whitelist propagation: not run (skipped (--skip-whitelist))

## Human false positives by class and IP class

| class | ip class | n | FP | stuck at sensor |
| --- | --- | --- | --- | --- |
| normal | datacenter | 30 | 3.3% (1/30) | 0 |
| normal | mobile | 20 | 0.0% (0/20) | 0 |
| privacy | datacenter | 10 | 0.0% (0/10) | 0 |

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
| `human-edge-default-mobile` | human | m3-strict-pow | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-default-mobile` | human | m3-balanced-pow | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-default-dc` | human | m3-strict-pow | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-default-dc` | human | m3-balanced-pow | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-default-mobile` | human | m3-strict-pow | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-default-mobile` | human | m3-balanced-pow | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-default-dc` | human | m3-strict-pow | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-default-dc` | human | m3-balanced-pow | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-private-dc` | human (privacy) | m3-strict-pow | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-private-dc` | human (privacy) | m3-balanced-pow | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-devtools-dc` | human | m3-strict-pow | 5 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 |
| `human-edge-devtools-dc` | human | m3-balanced-pow | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

## Per-profile rates and top signals

| profile | label | expected | result | top 5 signals (cases fired) |
| --- | --- | --- | --- | --- |
| `human-edge-default-mobile` | Microsoft Edge, default, mobile IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/10); invisible-challenge pass n/a | l1.asn.mobile (10), l1.tls.browser_match (10), l8.nav.uniform_timing (5) |
| `human-edge-default-dc` | Microsoft Edge, default, datacenter IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/10); invisible-challenge pass n/a | l1.asn.datacenter (10), l1.tls.browser_match (10), l5.lang.geo_mismatch (8) |
| `human-chrome-default-mobile` | Google Chrome, default, mobile IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/10); invisible-challenge pass n/a | l1.asn.mobile (10), l1.tls.browser_match (10), l1.proxy.session_burst (6) |
| `human-chrome-default-dc` | Google Chrome, default, datacenter IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/10); invisible-challenge pass n/a | l1.asn.datacenter (10), l1.tls.browser_match (10), l5.lang.geo_mismatch (10), l1.proxy.session_burst (6) |
| `human-edge-private-dc` | Microsoft Edge, InPrivate/Incognito, datacenter IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/10); invisible-challenge pass n/a | l1.tls.browser_match (10), l1.asn.datacenter (9), l5.lang.geo_mismatch (8), l1.proxy.session_burst (6) |
| `human-edge-devtools-dc` | Microsoft Edge, DevTools open (--auto-open-devtools-for-tabs), datacenter IP (normal launch, temp profile, no automation) | human | FP 10.0% (1/10); invisible-challenge pass 0.0% (0/1) | l1.tls.browser_match (10), l1.asn.datacenter (9), l8.nav.enumeration (6), l5.lang.geo_mismatch (6), l1.proxy.session_burst (4) |

## Environment notes

- node v26.7.0 on win32/x64; redis redis://localhost:6379/0
- Headed run (--allow-headed): 60 headed cases, estimated 15 min.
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
