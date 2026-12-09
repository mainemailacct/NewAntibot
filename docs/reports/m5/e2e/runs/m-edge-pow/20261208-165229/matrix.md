# Bot-vs-human test matrix

Run `b7d3fe` started 2026-12-08T15:52:29.648Z; edge `https://localhost:8443`; n=5 per profile x scenario.

## Summary

- Bot detection rate (bot did not reach destination/targeted): **n/a**
- Human false-positive rate, real non-automated browsers (anything except destination/targeted): **28.0% (7/25)**
  - normally launched: 28.0% (7/25)
- Invisible-challenge pass rate (CHALLENGE ended at destination): all 0.0% (0/2); humans 0.0% (0/2)
- Verified agents reaching the real destination: n/a
- Unresolved (stuck at the sensor page, a PoW page or a puzzle page, never completed): **2** (sensor 0, PoW 2, puzzle 0); client/edge errors (excluded from rates): 0
- PoW / puzzle challenge pass rate (served a challenge page, ended at the destination): all 89.5% (17/19); humans 89.5% (17/19); bots n/a
- Human escalation rate (humans served a PoW or puzzle page): 76.0% (19/25) - friction, never a block (16.1); puzzle shown to humans: 0.0% (0/25)
- PoW solve time (server pow_ms, else client-measured): n=17, p50 841 ms, p95 7173 ms, min 190 ms, max 7173 ms - above the 1.5 s p95 guardrail
- Harness artefact (fix-list 20): `l4.device.many_ips` fired on 0 of 25 human runs - one physical machine simulates several IPs; none observed.
- Sensor round trip, browsers (sensor page response -> destination): n=18, p50 1979 ms, p95 8867 ms - FAIL (target < 500 ms p50); every run uses a cold temp profile (GPU/process warm-up included), so this is an upper bound
- Whitelist propagation: not run (skipped (--skip-whitelist))

## Human false positives by class and IP class

| class | ip class | n | FP | stuck at sensor |
| --- | --- | --- | --- | --- |
| normal | datacenter | 25 | 28.0% (7/25) | 0 |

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
| `human-edge-default-dc` | human | m3-strict-pow | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-default-dc` | human | m3-strict-pow | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-jitless-dc` | human | m3-strict-pow | 5 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 |
| `human-chrome-jitless-dc` | human | m3-strict-pow | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-esmoff-dc` | human | m3-strict-pow | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

## Per-profile rates and top signals

| profile | label | expected | result | top 5 signals (cases fired) |
| --- | --- | --- | --- | --- |
| `human-edge-default-dc` | Microsoft Edge, default, datacenter IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/5); invisible-challenge pass n/a | l1.tls.browser_match (5), l1.asn.datacenter (4), l5.lang.geo_mismatch (3) |
| `human-chrome-default-dc` | Google Chrome, default, datacenter IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/5); invisible-challenge pass n/a | l1.asn.datacenter (5), l1.tls.browser_match (5), l5.lang.geo_mismatch (5) |
| `human-edge-jitless-dc` | Microsoft Edge, T-064b: --js-flags=--jitless (JIT off control for the Edge PoW test), datacenter IP (normal launch, temp profile, no automation) | human | FP 40.0% (2/5); invisible-challenge pass 0.0% (0/2) | l1.asn.datacenter (5), l1.tls.browser_match (5), l5.lang.geo_mismatch (5), l1.proxy.session_burst (1) |
| `human-chrome-jitless-dc` | Google Chrome, T-064b: --js-flags=--jitless (JIT off control for the Edge PoW test), datacenter IP (normal launch, temp profile, no automation) | human | FP 100.0% (5/5); invisible-challenge pass n/a | l1.asn.datacenter (5), l1.proxy.session_burst (5), l1.tls.browser_match (5), l3.wasm.anomaly (5), l5.lang.geo_mismatch (5) |
| `human-edge-esmoff-dc` | Microsoft Edge, T-064b: --enable-features=msEdgeDisableEnhancedSecurityMode (Edge enhanced security off, if the feature name is honoured), datacenter IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/5); invisible-challenge pass n/a | l1.asn.datacenter (5), l1.tls.browser_match (5), l1.proxy.session_burst (4), l5.lang.geo_mismatch (1) |

## Environment notes

- node v26.7.0 on win32/x64; redis redis://localhost:6379/0
- Headed run (--allow-headed): 25 headed cases, estimated 6 min.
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
