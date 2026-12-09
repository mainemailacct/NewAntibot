# Bot-vs-human test matrix

Run `d26129` started 2026-11-29T08:06:42.443Z; edge `http://localhost:8088`; n=5 per profile x scenario.

## Summary

- Bot detection rate (bot did not reach destination/targeted): **n/a**
- Human false-positive rate, real non-automated browsers (anything except destination/targeted): **6.9% (5/72)**
  - normally launched: 11.6% (5/43)
  - privacy (InPrivate/Incognito, tracking prevention, RFP, Brave): 0.0% (0/29)
- Invisible-challenge pass rate (CHALLENGE ended at destination): all n/a; humans n/a
- Verified agents reaching the real destination: n/a
- Unresolved (stuck at sensor page, never completed): **0**; client/edge errors (excluded from rates): 3
- Sensor round trip, browsers (sensor page response -> destination): n=49, p50 627 ms, p95 1760 ms - FAIL (target < 500 ms p50); every run uses a cold temp profile (GPU/process warm-up included), so this is an upper bound
- Whitelist propagation: not run (skipped (--skip-whitelist))

## Human false positives by class and IP class

| class | ip class | n | FP | stuck at sensor |
| --- | --- | --- | --- | --- |
| normal | datacenter | 15 | 33.3% (5/15) | 0 |
| normal | mobile | 14 | 0.0% (0/14) | 0 |
| normal | residential | 14 | 0.0% (0/14) | 0 |
| privacy | mobile | 14 | 0.0% (0/14) | 0 |
| privacy | residential | 15 | 0.0% (0/15) | 0 |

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
| `human-firefox-default-resi` | human | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-firefox-default-resi` | human | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-firefox-default-resi` | human | permissive-invisible | 5 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `human-firefox-default-mobile` | human | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-firefox-default-mobile` | human | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-firefox-default-mobile` | human | permissive-invisible | 5 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `human-firefox-default-dc` | human | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `human-firefox-default-dc` | human | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-firefox-default-dc` | human | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-firefox-rfp-resi` | human (privacy) | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-firefox-rfp-resi` | human (privacy) | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-firefox-rfp-resi` | human (privacy) | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-firefox-rfp-mobile` | human (privacy) | strict-invisible | 5 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `human-firefox-rfp-mobile` | human (privacy) | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-firefox-rfp-mobile` | human (privacy) | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

## Per-profile rates and top signals

| profile | label | expected | result | top 5 signals (cases fired) |
| --- | --- | --- | --- | --- |
| `human-firefox-default-resi` | Firefox, default, residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/14); invisible-challenge pass n/a | l1.tls.plaintext (14), l1.asn.residential (14), l5.lang.geo_mismatch (2) |
| `human-firefox-default-mobile` | Firefox, default, mobile IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/14); invisible-challenge pass n/a | l1.tls.plaintext (14), l1.asn.mobile (14) |
| `human-firefox-default-dc` | Firefox, default, datacenter IP (normal launch, temp profile, no automation) | human | FP 33.3% (5/15); invisible-challenge pass n/a | l1.asn.datacenter (15), l1.tls.plaintext (15), l5.lang.geo_mismatch (6) |
| `human-firefox-rfp-resi` | Firefox, privacy.resistFingerprinting=true, residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/15); invisible-challenge pass n/a | l1.tls.plaintext (15), l1.asn.residential (15), l4.canvas.noise (10), l5.lang.geo_mismatch (2) |
| `human-firefox-rfp-mobile` | Firefox, privacy.resistFingerprinting=true, mobile IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/14); invisible-challenge pass n/a | l1.tls.plaintext (14), l1.asn.mobile (14), l4.canvas.noise (9) |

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
