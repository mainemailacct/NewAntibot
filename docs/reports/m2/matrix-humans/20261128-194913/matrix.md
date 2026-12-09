# Bot-vs-human test matrix

Run `b9b94f` started 2026-11-28T18:49:13.238Z; edge `https://localhost:8443`; n=5 per profile x scenario.

## Summary

- Bot detection rate (bot did not reach destination/targeted): **n/a**
- Human false-positive rate, real non-automated browsers (anything except destination/targeted): **14.7% (73/496)**
  - normally launched: 6.5% (19/293)
  - privacy (InPrivate/Incognito, tracking prevention, RFP, Brave): 14.7% (17/116)
  - JavaScript disabled: 42.5% (37/87)
- Invisible-challenge pass rate (CHALLENGE ended at destination): all n/a; humans n/a
- Verified agents reaching the real destination: n/a
- Unresolved (stuck at sensor page, never completed): **0**; client/edge errors (excluded from rates): 89
- Sensor round trip, browsers (sensor page response -> destination): n=235, p50 639 ms, p95 823 ms - FAIL (target < 500 ms p50); every run uses a cold temp profile (GPU/process warm-up included), so this is an upper bound
- Whitelist propagation: not run (skipped (--skip-whitelist))

## Human false positives by class and IP class

| class | ip class | n | FP | stuck at sensor |
| --- | --- | --- | --- | --- |
| nojs | datacenter | 29 | 96.6% (28/29) | 0 |
| nojs | mobile | 29 | 31.0% (9/29) | 0 |
| nojs | residential | 29 | 0.0% (0/29) | 0 |
| normal | - | 30 | 0.0% (0/30) | 0 |
| normal | datacenter | 29 | 65.5% (19/29) | 0 |
| normal | mobile | 117 | 0.0% (0/117) | 0 |
| normal | residential | 117 | 0.0% (0/117) | 0 |
| privacy | datacenter | 28 | 60.7% (17/28) | 0 |
| privacy | mobile | 44 | 0.0% (0/44) | 0 |
| privacy | residential | 44 | 0.0% (0/44) | 0 |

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
| `human-edge-normal` | human | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-normal` | human | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-normal` | human | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-normal` | human | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-default-resi` | human | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-default-resi` | human | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-default-resi` | human | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-default-mobile` | human | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-default-mobile` | human | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-default-mobile` | human | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-default-dc` | human | strict-invisible | 5 | 0 | 0 | 4 | 0 | 0 | 0 | 0 | 1 |
| `human-edge-default-dc` | human | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-default-dc` | human | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-default-resi` | human | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-default-resi` | human | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-default-resi` | human | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-default-mobile` | human | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-default-mobile` | human | balanced-invisible | 5 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `human-chrome-default-mobile` | human | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-default-dc` | human | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-default-dc` | human | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-default-dc` | human | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-firefox-default-resi` | human | strict-invisible | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| `human-firefox-default-resi` | human | balanced-invisible | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| `human-firefox-default-resi` | human | permissive-invisible | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| `human-firefox-default-mobile` | human | strict-invisible | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| `human-firefox-default-mobile` | human | balanced-invisible | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| `human-firefox-default-mobile` | human | permissive-invisible | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| `human-firefox-default-dc` | human | strict-invisible | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| `human-firefox-default-dc` | human | balanced-invisible | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| `human-firefox-default-dc` | human | permissive-invisible | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| `human-edge-de-ch-resi` | human | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-de-ch-resi` | human | balanced-invisible | 5 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `human-edge-de-ch-resi` | human | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-de-ch-mobile` | human | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-de-ch-mobile` | human | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-de-ch-mobile` | human | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-de-ch-resi` | human | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-de-ch-resi` | human | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-de-ch-resi` | human | permissive-invisible | 5 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `human-chrome-de-ch-mobile` | human | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-de-ch-mobile` | human | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-de-ch-mobile` | human | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-dark-resi` | human | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-dark-resi` | human | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-dark-resi` | human | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-dark-mobile` | human | strict-invisible | 5 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `human-edge-dark-mobile` | human | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-dark-mobile` | human | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-dark-resi` | human | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-dark-resi` | human | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-dark-resi` | human | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-dark-mobile` | human | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-dark-mobile` | human | balanced-invisible | 5 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `human-chrome-dark-mobile` | human | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-small-resi` | human | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-small-resi` | human | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-small-resi` | human | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-small-mobile` | human | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-small-mobile` | human | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-small-mobile` | human | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-small-resi` | human | strict-invisible | 5 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `human-chrome-small-resi` | human | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-small-resi` | human | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-small-mobile` | human | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-small-mobile` | human | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-small-mobile` | human | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-private-resi` | human (privacy) | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-private-resi` | human (privacy) | balanced-invisible | 5 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `human-edge-private-resi` | human (privacy) | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-private-mobile` | human (privacy) | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-private-mobile` | human (privacy) | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-private-mobile` | human (privacy) | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-private-dc` | human (privacy) | strict-invisible | 5 | 2 | 0 | 3 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-private-dc` | human (privacy) | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-private-dc` | human (privacy) | permissive-invisible | 5 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `human-chrome-private-resi` | human (privacy) | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-private-resi` | human (privacy) | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-private-resi` | human (privacy) | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-private-mobile` | human (privacy) | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-private-mobile` | human (privacy) | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-private-mobile` | human (privacy) | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-private-dc` | human (privacy) | strict-invisible | 5 | 0 | 0 | 4 | 0 | 0 | 0 | 0 | 1 |
| `human-chrome-private-dc` | human (privacy) | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-private-dc` | human (privacy) | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-tracking-strict-resi` | human (privacy) | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-tracking-strict-resi` | human (privacy) | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-tracking-strict-resi` | human (privacy) | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-tracking-strict-mobile` | human (privacy) | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-tracking-strict-mobile` | human (privacy) | balanced-invisible | 5 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `human-edge-tracking-strict-mobile` | human (privacy) | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-firefox-rfp-resi` | human (privacy) | strict-invisible | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| `human-firefox-rfp-resi` | human (privacy) | balanced-invisible | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| `human-firefox-rfp-resi` | human (privacy) | permissive-invisible | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| `human-firefox-rfp-mobile` | human (privacy) | strict-invisible | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| `human-firefox-rfp-mobile` | human (privacy) | balanced-invisible | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| `human-firefox-rfp-mobile` | human (privacy) | permissive-invisible | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| `human-edge-nojs-resi` | human (nojs) | strict-invisible | 5 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `human-edge-nojs-resi` | human (nojs) | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-nojs-resi` | human (nojs) | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-nojs-mobile` | human (nojs) | strict-invisible | 5 | 1 | 0 | 4 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-nojs-mobile` | human (nojs) | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-nojs-mobile` | human (nojs) | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-nojs-dc` | human (nojs) | strict-invisible | 5 | 1 | 0 | 4 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-nojs-dc` | human (nojs) | balanced-invisible | 5 | 0 | 0 | 4 | 0 | 0 | 0 | 0 | 1 |
| `human-edge-nojs-dc` | human (nojs) | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-nojs-resi` | human (nojs) | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-nojs-resi` | human (nojs) | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-nojs-resi` | human (nojs) | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-nojs-mobile` | human (nojs) | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-nojs-mobile` | human (nojs) | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-nojs-mobile` | human (nojs) | permissive-invisible | 5 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `human-chrome-nojs-dc` | human (nojs) | strict-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-nojs-dc` | human (nojs) | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-nojs-dc` | human (nojs) | permissive-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |

## Per-profile rates and top signals

| profile | label | expected | result | top 5 signals (cases fired) |
| --- | --- | --- | --- | --- |
| `human-edge-normal` | Microsoft Edge, normal launch (temp profile, no automation) | human | FP 0.0% (0/15); invisible-challenge pass n/a | l1.tls.browser_match (15) |
| `human-chrome-normal` | Google Chrome, normal launch (temp profile, no automation) | human | FP 0.0% (0/15); invisible-challenge pass n/a | l1.tls.browser_match (15) |
| `human-edge-default-resi` | Microsoft Edge, default, residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/15); invisible-challenge pass n/a | l1.tls.browser_match (15), l1.ip.flagged (12), l1.asn.residential (12), l5.lang.geo_mismatch (2) |
| `human-edge-default-mobile` | Microsoft Edge, default, mobile IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/15); invisible-challenge pass n/a | l1.tls.browser_match (15), l1.ip.flagged (14), l1.asn.mobile (14) |
| `human-edge-default-dc` | Microsoft Edge, default, datacenter IP (normal launch, temp profile, no automation) | human | FP 64.3% (9/14); invisible-challenge pass n/a | l1.asn.datacenter (14), l1.ip.flagged (14), l1.tls.browser_match (14), l3.sensor.incomplete (5) |
| `human-chrome-default-resi` | Google Chrome, default, residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/15); invisible-challenge pass n/a | l1.ip.flagged (15), l1.tls.browser_match (15), l1.asn.residential (15), l5.lang.geo_mismatch (2) |
| `human-chrome-default-mobile` | Google Chrome, default, mobile IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/14); invisible-challenge pass n/a | l1.ip.flagged (14), l1.asn.mobile (14), l1.tls.browser_match (14) |
| `human-chrome-default-dc` | Google Chrome, default, datacenter IP (normal launch, temp profile, no automation) | human | FP 66.7% (10/15); invisible-challenge pass n/a | l1.asn.datacenter (15), l1.ip.flagged (15), l1.tls.browser_match (15), l3.sensor.incomplete (5) |
| `human-firefox-default-resi` | Firefox, default, residential IP (normal launch, temp profile, no automation) | human | FP n/a; invisible-challenge pass n/a | - |
| `human-firefox-default-mobile` | Firefox, default, mobile IP (normal launch, temp profile, no automation) | human | FP n/a; invisible-challenge pass n/a | - |
| `human-firefox-default-dc` | Firefox, default, datacenter IP (normal launch, temp profile, no automation) | human | FP n/a; invisible-challenge pass n/a | - |
| `human-edge-de-ch-resi` | Microsoft Edge, --lang=de-CH, residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/14); invisible-challenge pass n/a | l1.tls.browser_match (14), l1.ip.flagged (12), l1.asn.residential (12), l5.lang.geo_mismatch (3) |
| `human-edge-de-ch-mobile` | Microsoft Edge, --lang=de-CH, mobile IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/15); invisible-challenge pass n/a | l1.ip.flagged (15), l1.asn.mobile (15), l1.tls.browser_match (15), l5.lang.geo_mismatch (10) |
| `human-chrome-de-ch-resi` | Google Chrome, --lang=de-CH, residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/14); invisible-challenge pass n/a | l1.ip.flagged (14), l1.tls.browser_match (14), l1.asn.residential (14), l5.lang.geo_mismatch (4) |
| `human-chrome-de-ch-mobile` | Google Chrome, --lang=de-CH, mobile IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/15); invisible-challenge pass n/a | l1.ip.flagged (15), l1.asn.mobile (15), l1.tls.browser_match (15), l5.lang.geo_mismatch (10) |
| `human-edge-dark-resi` | Microsoft Edge, dark mode, residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/15); invisible-challenge pass n/a | l1.ip.flagged (15), l1.tls.browser_match (15), l1.asn.residential (15), l5.lang.geo_mismatch (2) |
| `human-edge-dark-mobile` | Microsoft Edge, dark mode, mobile IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/14); invisible-challenge pass n/a | l1.ip.flagged (14), l1.asn.mobile (14), l1.tls.browser_match (14) |
| `human-chrome-dark-resi` | Google Chrome, dark mode, residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/15); invisible-challenge pass n/a | l1.ip.flagged (15), l1.tls.browser_match (15), l1.asn.residential (15), l1.proxy.fp_diversity (2), l5.lang.geo_mismatch (2) |
| `human-chrome-dark-mobile` | Google Chrome, dark mode, mobile IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/14); invisible-challenge pass n/a | l1.ip.flagged (14), l1.asn.mobile (14), l1.tls.browser_match (14) |
| `human-edge-small-resi` | Microsoft Edge, small window, residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/15); invisible-challenge pass n/a | l1.ip.flagged (15), l1.tls.browser_match (15), l1.asn.residential (15), l1.proxy.fp_diversity (3), l5.lang.geo_mismatch (2) |
| `human-edge-small-mobile` | Microsoft Edge, small window, mobile IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/15); invisible-challenge pass n/a | l1.ip.flagged (15), l1.asn.mobile (15), l1.tls.browser_match (15), l1.proxy.session_burst (2) |
| `human-chrome-small-resi` | Google Chrome, small window, residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/14); invisible-challenge pass n/a | l1.ip.flagged (14), l1.tls.browser_match (14), l1.asn.residential (14), l1.proxy.fp_diversity (2), l5.lang.geo_mismatch (2) |
| `human-chrome-small-mobile` | Google Chrome, small window, mobile IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/15); invisible-challenge pass n/a | l1.ip.flagged (15), l1.asn.mobile (15), l1.tls.browser_match (15) |
| `human-edge-private-resi` | Microsoft Edge, InPrivate/Incognito, residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/14); invisible-challenge pass n/a | l1.ip.flagged (14), l1.tls.browser_match (14), l1.asn.residential (14), l1.proxy.fp_diversity (3), l5.lang.geo_mismatch (2) |
| `human-edge-private-mobile` | Microsoft Edge, InPrivate/Incognito, mobile IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/15); invisible-challenge pass n/a | l1.ip.flagged (15), l1.asn.mobile (15), l1.tls.browser_match (15) |
| `human-edge-private-dc` | Microsoft Edge, InPrivate/Incognito, datacenter IP (normal launch, temp profile, no automation) | human | FP 57.1% (8/14); invisible-challenge pass n/a | l1.tls.browser_match (14), l1.asn.datacenter (12), l1.ip.flagged (12), l3.sensor.incomplete (5), l5.lang.geo_mismatch (1) |
| `human-chrome-private-resi` | Google Chrome, InPrivate/Incognito, residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/15); invisible-challenge pass n/a | l1.ip.flagged (15), l1.tls.browser_match (15), l1.asn.residential (15), l1.proxy.fp_diversity (3), l5.lang.geo_mismatch (2) |
| `human-chrome-private-mobile` | Google Chrome, InPrivate/Incognito, mobile IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/15); invisible-challenge pass n/a | l1.tls.browser_match (15), l1.ip.flagged (14), l1.asn.mobile (14) |
| `human-chrome-private-dc` | Google Chrome, InPrivate/Incognito, datacenter IP (normal launch, temp profile, no automation) | human | FP 64.3% (9/14); invisible-challenge pass n/a | l1.asn.datacenter (14), l1.ip.flagged (14), l1.tls.browser_match (14), l3.sensor.incomplete (5) |
| `human-edge-tracking-strict-resi` | Microsoft Edge, strict tracking prevention (prefs, best effort), residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/15); invisible-challenge pass n/a | l1.ip.flagged (15), l1.tls.browser_match (15), l1.asn.residential (15), l1.proxy.fp_diversity (3), l5.lang.geo_mismatch (2) |
| `human-edge-tracking-strict-mobile` | Microsoft Edge, strict tracking prevention (prefs, best effort), mobile IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/14); invisible-challenge pass n/a | l1.tls.browser_match (14), l1.ip.flagged (13), l1.asn.mobile (13) |
| `human-firefox-rfp-resi` | Firefox, privacy.resistFingerprinting=true, residential IP (normal launch, temp profile, no automation) | human | FP n/a; invisible-challenge pass n/a | - |
| `human-firefox-rfp-mobile` | Firefox, privacy.resistFingerprinting=true, mobile IP (normal launch, temp profile, no automation) | human | FP n/a; invisible-challenge pass n/a | - |
| `human-edge-nojs-resi` | Microsoft Edge, JavaScript disabled, residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/14); invisible-challenge pass n/a | l2.ch.inconsistent (14), l1.tls.browser_match (14), l1.ip.flagged (11), l1.asn.residential (11), l3.sensor.no_js (9) |
| `human-edge-nojs-mobile` | Microsoft Edge, JavaScript disabled, mobile IP (normal launch, temp profile, no automation) | human | FP 26.7% (4/15); invisible-challenge pass n/a | l2.ch.inconsistent (15), l1.tls.browser_match (15), l1.ip.flagged (13), l1.asn.mobile (13), l3.sensor.no_js (10) |
| `human-edge-nojs-dc` | Microsoft Edge, JavaScript disabled, datacenter IP (normal launch, temp profile, no automation) | human | FP 92.9% (13/14); invisible-challenge pass n/a | l2.ch.inconsistent (14), l1.tls.browser_match (14), l1.asn.datacenter (13), l1.ip.flagged (13), l3.sensor.no_js (6) |
| `human-chrome-nojs-resi` | Google Chrome, JavaScript disabled, residential IP (normal launch, temp profile, no automation) | human | FP 0.0% (0/15); invisible-challenge pass n/a | l2.ch.inconsistent (15), l1.ip.flagged (15), l1.tls.browser_match (15), l1.asn.residential (15), l3.sensor.no_js (10) |
| `human-chrome-nojs-mobile` | Google Chrome, JavaScript disabled, mobile IP (normal launch, temp profile, no automation) | human | FP 35.7% (5/14); invisible-challenge pass n/a | l1.ip.flagged (14), l2.ch.inconsistent (14), l1.asn.mobile (14), l1.tls.browser_match (14), l3.sensor.no_js (10) |
| `human-chrome-nojs-dc` | Google Chrome, JavaScript disabled, datacenter IP (normal launch, temp profile, no automation) | human | FP 100.0% (15/15); invisible-challenge pass n/a | l1.asn.datacenter (15), l1.ip.flagged (15), l2.ch.inconsistent (15), l1.tls.browser_match (15), l3.sensor.no_js (5) |

## Environment notes

- node v26.7.0 on win32/x64; redis redis://localhost:6379/0
- Skipped profiles:
  - `human-brave-default-resi`: brave not installed (skipped)
  - `human-brave-default-mobile`: brave not installed (skipped)
  - `human-brave-default-dc`: brave not installed (skipped)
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
