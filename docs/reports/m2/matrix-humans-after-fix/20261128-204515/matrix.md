# Bot-vs-human test matrix

Run `494b4f` started 2026-11-28T19:45:15.531Z; edge `https://localhost:8443`; n=5 per profile x scenario.

## Summary

- Bot detection rate (bot did not reach destination/targeted): **n/a**
- Human false-positive rate, real non-automated browsers (anything except destination/targeted): **6.0% (20/331)**
  - normally launched: 0.0% (0/195)
  - privacy (InPrivate/Incognito, tracking prevention, RFP, Brave): 0.0% (0/77)
  - JavaScript disabled: 33.9% (20/59)
- Invisible-challenge pass rate (CHALLENGE ended at destination): all n/a; humans n/a
- Verified agents reaching the real destination: n/a
- Unresolved (stuck at sensor page, never completed): **0**; client/edge errors (excluded from rates): 9
- Sensor round trip, browsers (sensor page response -> destination): n=272, p50 638 ms, p95 1566 ms - FAIL (target < 500 ms p50); every run uses a cold temp profile (GPU/process warm-up included), so this is an upper bound
- Whitelist propagation: not run (skipped (--skip-whitelist))

## Human false positives by class and IP class

| class | ip class | n | FP | stuck at sensor |
| --- | --- | --- | --- | --- |
| nojs | datacenter | 20 | 100.0% (20/20) | 0 |
| nojs | mobile | 20 | 0.0% (0/20) | 0 |
| nojs | residential | 19 | 0.0% (0/19) | 0 |
| normal | - | 20 | 0.0% (0/20) | 0 |
| normal | datacenter | 20 | 0.0% (0/20) | 0 |
| normal | mobile | 76 | 0.0% (0/76) | 0 |
| normal | residential | 79 | 0.0% (0/79) | 0 |
| privacy | datacenter | 20 | 0.0% (0/20) | 0 |
| privacy | mobile | 28 | 0.0% (0/28) | 0 |
| privacy | residential | 29 | 0.0% (0/29) | 0 |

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
| `human-edge-normal` | human | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-normal` | human | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-normal` | human | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-normal` | human | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-default-resi` | human | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-default-resi` | human | balanced-invisible | 5 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `human-edge-default-mobile` | human | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-default-mobile` | human | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-default-dc` | human | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-default-dc` | human | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-default-resi` | human | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-default-resi` | human | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-default-mobile` | human | strict-invisible | 5 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `human-chrome-default-mobile` | human | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-default-dc` | human | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-default-dc` | human | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-de-ch-resi` | human | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-de-ch-resi` | human | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-de-ch-mobile` | human | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-de-ch-mobile` | human | balanced-invisible | 5 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `human-chrome-de-ch-resi` | human | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-de-ch-resi` | human | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-de-ch-mobile` | human | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-de-ch-mobile` | human | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-dark-resi` | human | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-dark-resi` | human | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-dark-mobile` | human | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-dark-mobile` | human | balanced-invisible | 5 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `human-chrome-dark-resi` | human | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-dark-resi` | human | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-dark-mobile` | human | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-dark-mobile` | human | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-small-resi` | human | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-small-resi` | human | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-small-mobile` | human | strict-invisible | 5 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `human-edge-small-mobile` | human | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-small-resi` | human | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-small-resi` | human | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-small-mobile` | human | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-small-mobile` | human | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-private-resi` | human (privacy) | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-private-resi` | human (privacy) | balanced-invisible | 5 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `human-edge-private-mobile` | human (privacy) | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-private-mobile` | human (privacy) | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-private-dc` | human (privacy) | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-private-dc` | human (privacy) | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-private-resi` | human (privacy) | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-private-resi` | human (privacy) | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-private-mobile` | human (privacy) | strict-invisible | 5 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `human-chrome-private-mobile` | human (privacy) | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-private-dc` | human (privacy) | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-private-dc` | human (privacy) | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-tracking-strict-resi` | human (privacy) | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-tracking-strict-resi` | human (privacy) | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-tracking-strict-mobile` | human (privacy) | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-tracking-strict-mobile` | human (privacy) | balanced-invisible | 5 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `human-edge-nojs-resi` | human (nojs) | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-nojs-resi` | human (nojs) | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-nojs-mobile` | human (nojs) | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-nojs-mobile` | human (nojs) | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-nojs-dc` | human (nojs) | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-nojs-dc` | human (nojs) | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-nojs-resi` | human (nojs) | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-nojs-resi` | human (nojs) | balanced-invisible | 5 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `human-chrome-nojs-mobile` | human (nojs) | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-nojs-mobile` | human (nojs) | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-nojs-dc` | human (nojs) | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-nojs-dc` | human (nojs) | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |

## Per-profile rates and top signals

| profile | label | expected | result | top 5 signals (cases fired) |
| --- | --- | --- | --- | --- |
| `human-edge-normal` | Microsoft Edge, normal launch (temp profile, no automation) | human | FP 0.0% (0/10); invisible-challenge pass n/a | l1.tls.browser_match (10) |
| `human-chrome-normal` | Google Chrome, normal launch (temp profile, no automation) | human | FP 0.0% (0/10); invisible-challenge pass n/a | l1.tls.browser_match (10) |
| `human-edge-default-resi` | Microsoft Edge, default, residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/9); invisible-challenge pass n/a | l1.tls.browser_match (9), l1.asn.residential (4), l5.lang.geo_mismatch (2) |
| `human-edge-default-mobile` | Microsoft Edge, default, mobile IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/10); invisible-challenge pass n/a | l1.tls.browser_match (10), l1.asn.mobile (5) |
| `human-edge-default-dc` | Microsoft Edge, default, datacenter IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/10); invisible-challenge pass n/a | l1.tls.browser_match (10), l1.asn.datacenter (7), l5.lang.geo_mismatch (4) |
| `human-chrome-default-resi` | Google Chrome, default, residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/10); invisible-challenge pass n/a | l1.tls.browser_match (10), l1.asn.residential (10), l5.lang.geo_mismatch (2) |
| `human-chrome-default-mobile` | Google Chrome, default, mobile IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/9); invisible-challenge pass n/a | l1.asn.mobile (9), l1.tls.browser_match (9) |
| `human-chrome-default-dc` | Google Chrome, default, datacenter IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/10); invisible-challenge pass n/a | l1.asn.datacenter (10), l1.tls.browser_match (10), l5.lang.geo_mismatch (3) |
| `human-edge-de-ch-resi` | Microsoft Edge, --lang=de-CH, residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/10); invisible-challenge pass n/a | l1.tls.browser_match (10), l1.asn.residential (10), l5.lang.geo_mismatch (4), l4.device.many_ips (1) |
| `human-edge-de-ch-mobile` | Microsoft Edge, --lang=de-CH, mobile IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/9); invisible-challenge pass n/a | l1.asn.mobile (9), l1.tls.browser_match (9), l5.lang.geo_mismatch (9) |
| `human-chrome-de-ch-resi` | Google Chrome, --lang=de-CH, residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/10); invisible-challenge pass n/a | l1.tls.browser_match (10), l1.asn.residential (10), l5.lang.geo_mismatch (4) |
| `human-chrome-de-ch-mobile` | Google Chrome, --lang=de-CH, mobile IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/10); invisible-challenge pass n/a | l1.asn.mobile (10), l1.tls.browser_match (10), l5.lang.geo_mismatch (10) |
| `human-edge-dark-resi` | Microsoft Edge, dark mode, residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/10); invisible-challenge pass n/a | l1.tls.browser_match (10), l1.asn.residential (10), l5.lang.geo_mismatch (2), l4.device.many_ips (1) |
| `human-edge-dark-mobile` | Microsoft Edge, dark mode, mobile IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/9); invisible-challenge pass n/a | l1.tls.browser_match (9), l1.asn.mobile (8) |
| `human-chrome-dark-resi` | Google Chrome, dark mode, residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/10); invisible-challenge pass n/a | l1.tls.browser_match (10), l1.asn.residential (10), l5.lang.geo_mismatch (2) |
| `human-chrome-dark-mobile` | Google Chrome, dark mode, mobile IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/10); invisible-challenge pass n/a | l1.asn.mobile (10), l1.tls.browser_match (10) |
| `human-edge-small-resi` | Microsoft Edge, small window, residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/10); invisible-challenge pass n/a | l1.tls.browser_match (10), l1.asn.residential (10), l5.lang.geo_mismatch (2) |
| `human-edge-small-mobile` | Microsoft Edge, small window, mobile IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/9); invisible-challenge pass n/a | l1.asn.mobile (9), l1.tls.browser_match (9) |
| `human-chrome-small-resi` | Google Chrome, small window, residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/10); invisible-challenge pass n/a | l1.tls.browser_match (10), l1.asn.residential (10), l5.lang.geo_mismatch (2) |
| `human-chrome-small-mobile` | Google Chrome, small window, mobile IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/10); invisible-challenge pass n/a | l1.asn.mobile (10), l1.tls.browser_match (10) |
| `human-edge-private-resi` | Microsoft Edge, InPrivate/Incognito, residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/9); invisible-challenge pass n/a | l1.tls.browser_match (9), l1.asn.residential (9), l5.lang.geo_mismatch (2), l4.device.many_ips (1) |
| `human-edge-private-mobile` | Microsoft Edge, InPrivate/Incognito, mobile IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/10); invisible-challenge pass n/a | l1.asn.mobile (10), l1.tls.browser_match (10) |
| `human-edge-private-dc` | Microsoft Edge, InPrivate/Incognito, datacenter IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/10); invisible-challenge pass n/a | l1.asn.datacenter (10), l1.tls.browser_match (10), l5.lang.geo_mismatch (3), l4.device.many_ips (1) |
| `human-chrome-private-resi` | Google Chrome, InPrivate/Incognito, residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/10); invisible-challenge pass n/a | l1.tls.browser_match (10), l1.asn.residential (10), l5.lang.geo_mismatch (2) |
| `human-chrome-private-mobile` | Google Chrome, InPrivate/Incognito, mobile IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/9); invisible-challenge pass n/a | l1.asn.mobile (9), l1.tls.browser_match (9) |
| `human-chrome-private-dc` | Google Chrome, InPrivate/Incognito, datacenter IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/10); invisible-challenge pass n/a | l1.asn.datacenter (10), l1.tls.browser_match (10), l5.lang.geo_mismatch (3) |
| `human-edge-tracking-strict-resi` | Microsoft Edge, strict tracking prevention (prefs, best effort), residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/10); invisible-challenge pass n/a | l1.tls.browser_match (10), l1.asn.residential (10), l5.lang.geo_mismatch (2) |
| `human-edge-tracking-strict-mobile` | Microsoft Edge, strict tracking prevention (prefs, best effort), mobile IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/9); invisible-challenge pass n/a | l1.asn.mobile (9), l1.tls.browser_match (9), l4.device.many_ips (2) |
| `human-edge-nojs-resi` | Microsoft Edge, JavaScript disabled, residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/10); invisible-challenge pass n/a | l3.sensor.no_js (10), l2.ch.inconsistent (10), l1.tls.browser_match (10), l1.asn.residential (10) |
| `human-edge-nojs-mobile` | Microsoft Edge, JavaScript disabled, mobile IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/10); invisible-challenge pass n/a | l3.sensor.no_js (10), l2.ch.inconsistent (10), l1.asn.mobile (10), l1.tls.browser_match (10) |
| `human-edge-nojs-dc` | Microsoft Edge, JavaScript disabled, datacenter IP (normal launch, temp profile, no automation) | human | FP 100.0% (10/10); invisible-challenge pass n/a | l1.asn.datacenter (10), l2.ch.inconsistent (10), l1.tls.browser_match (10), l3.sensor.no_js (5) |
| `human-chrome-nojs-resi` | Google Chrome, JavaScript disabled, residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/9); invisible-challenge pass n/a | l3.sensor.no_js (9), l2.ch.inconsistent (9), l1.tls.browser_match (9), l1.asn.residential (9), l1.proxy.fp_diversity (2) |
| `human-chrome-nojs-mobile` | Google Chrome, JavaScript disabled, mobile IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/10); invisible-challenge pass n/a | l3.sensor.no_js (10), l2.ch.inconsistent (10), l1.asn.mobile (10), l1.tls.browser_match (10) |
| `human-chrome-nojs-dc` | Google Chrome, JavaScript disabled, datacenter IP (normal launch, temp profile, no automation) | human | FP 100.0% (10/10); invisible-challenge pass n/a | l1.asn.datacenter (10), l1.ip.flagged (10), l2.ch.inconsistent (10), l1.tls.browser_match (10) |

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
