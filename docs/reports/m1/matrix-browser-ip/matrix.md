# Bot-vs-human test matrix

Run `93df74` started 2026-11-26T16:28:47.085Z; edge `https://localhost:8443`; n=5 per profile x scenario.

## Summary

- Bot detection rate (bot did not reach destination): **33.3% (10/30)**
- Human false-positive rate (decoy/tarpit/403/interactive challenge): **0.0% (0/60)**
  - normally launched humans: n/a; scripted humans (`human_scripted`, automation flags present): 0.0% (0/60)
- Invisible-challenge pass rate (CHALLENGE ended at destination): all 100.0% (5/5); humans n/a
- Verified agents reaching the real destination: n/a
- Whitelist propagation: not run (skipped (--skip-whitelist))

## Detection rate per bot category

| category | n | detected | rate |
| --- | --- | --- | --- |
| datacenter_browser | 30 | 10 | 33.3% (10/30) |

## Matrix (profile x scenario)

Columns: n, ALLOW, WHITELIST, CHALLENGE->passed (reached destination), CHALLENGE->stuck, DECEIVE, BLOCK (403/tarpit), ERR (client/edge error, excluded from rates).

| profile | expected | scenario | n | ALLOW | WHITELIST | CHAL->passed | CHAL->stuck | DECEIVE | BLOCK | ERR |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `human-scripted-chromium-residential-ip` | human (scripted) | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-chromium-residential-ip` | human (scripted) | strict-none | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-chromium-residential-ip` | human (scripted) | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-chromium-residential-ip` | human (scripted) | balanced-none | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-chromium-residential-ip` | human (scripted) | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-chromium-residential-ip` | human (scripted) | permissive-none | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-chromium-mobile-ip` | human (scripted) | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-chromium-mobile-ip` | human (scripted) | strict-none | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-chromium-mobile-ip` | human (scripted) | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-chromium-mobile-ip` | human (scripted) | balanced-none | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-chromium-mobile-ip` | human (scripted) | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-chromium-mobile-ip` | human (scripted) | permissive-none | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| `browser-datacenter-ip` | bot | strict-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `browser-datacenter-ip` | bot | strict-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `browser-datacenter-ip` | bot | balanced-invisible | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 |
| `browser-datacenter-ip` | bot | balanced-none | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| `browser-datacenter-ip` | bot | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| `browser-datacenter-ip` | bot | permissive-none | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 |

## Per-profile rates and top signals

| profile | label | expected | result | top 5 signals (cases fired) |
| --- | --- | --- | --- | --- |
| `human-scripted-chromium-residential-ip` | Playwright headed Chromium (real browser fingerprint) from residential ISP IPs (human_scripted) | human | FP 0.0% (0/30); invisible-challenge pass n/a | l1.tls.browser_match (29), l1.ip.flagged (28), l1.asn.residential (28) |
| `human-scripted-chromium-mobile-ip` | Playwright headed Chromium (real browser fingerprint) from mobile carrier IPs (human_scripted) | human | FP 0.0% (0/30); invisible-challenge pass n/a | l1.ip.flagged (30), l1.asn.mobile (30), l1.tls.browser_match (30) |
| `browser-datacenter-ip` | Playwright headed Chromium (real browser fingerprint, human-like) from datacenter IPs: scraper with a real browser | bot | detected 33.3% (10/30) | l1.asn.datacenter (30), l1.ip.flagged (30), l1.tls.browser_match (30) |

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
