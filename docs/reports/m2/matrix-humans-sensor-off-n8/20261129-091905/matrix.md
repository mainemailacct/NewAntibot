# Bot-vs-human test matrix

Run `755d15` started 2026-11-29T08:19:05.380Z; edge `https://localhost:8443`; n=5 per profile x scenario.

## Summary

- Bot detection rate (bot did not reach destination/targeted): **n/a**
- Human false-positive rate, real non-automated browsers (anything except destination/targeted): **0.0% (0/48)**
  - normally launched: 0.0% (0/48)
- Invisible-challenge pass rate (CHALLENGE ended at destination): all n/a; humans n/a
- Verified agents reaching the real destination: n/a
- Unresolved (stuck at sensor page, never completed): **0**; client/edge errors (excluded from rates): 0
- Sensor round trip, browsers (sensor page response -> destination): n=0, p50 n/a, p95 n/a
- Whitelist propagation: not run (skipped (--skip-whitelist))

## Human false positives by class and IP class

| class | ip class | n | FP | stuck at sensor |
| --- | --- | --- | --- | --- |
| normal | - | 48 | 0.0% (0/48) | 0 |

## Detection rate per bot category

| category | n | detected | rate |
| --- | --- | --- | --- |

## Caught by layer (bots, dev decisions)

"phase 1:Lx" = decided at the request phase (decisive layer = most positive points); "sensor:Lx" = decided after the sensor phase; "unresolved" = never completed the sensor (no JS / non-browser).

| profile | expected layer | n | detected | caught by | top signals |
| --- | --- | --- | --- | --- | --- |

## Matrix (profile x scenario)

Columns are final outcomes: destination, targeted, decoy, tarpit, block (403), stuck at sensor page, stuck at M1 challenge, error (client/edge error, excluded from rates). Scenarios: `{mode}-invisible` = sensor auto, `{mode}-sensor-off` = M1 token flow, `{mode}-none` = no challenge (sensor off).

| profile | expected | scenario | n | dest | targeted | decoy | tarpit | block | stuck_sensor | stuck_chal | error |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `human-edge-normal` | human | strict-sensor-off | 8 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-normal` | human | balanced-sensor-off | 8 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-normal` | human | permissive-sensor-off | 8 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-normal` | human | strict-sensor-off | 8 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-normal` | human | balanced-sensor-off | 8 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-normal` | human | permissive-sensor-off | 8 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

## Per-profile rates and top signals

| profile | label | expected | result | top 5 signals (cases fired) |
| --- | --- | --- | --- | --- |
| `human-edge-normal` | Microsoft Edge, normal launch (temp profile, no automation) | human | FP 0.0% (0/24); invisible-challenge pass n/a | l1.tls.browser_match (24) |
| `human-chrome-normal` | Google Chrome, normal launch (temp profile, no automation) | human | FP 0.0% (0/24); invisible-challenge pass n/a | l1.tls.browser_match (24) |

## Environment notes

- node v26.7.0 on win32/x64; redis redis://localhost:6379/0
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
