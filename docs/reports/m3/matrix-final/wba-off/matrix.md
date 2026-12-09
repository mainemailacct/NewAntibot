# Bot-vs-human test matrix

Run `c0ec94` started 2026-12-07T14:43:22.047Z; edge `https://localhost:8443`; n=5 per profile x scenario.

## Summary

- Bot detection rate (bot did not reach destination/targeted): **100.0% (15/15)**
- Human false-positive rate, real non-automated browsers (anything except destination/targeted): **n/a**
- Invisible-challenge pass rate (CHALLENGE ended at destination): all n/a; humans n/a
- Verified agents reaching the real destination: n/a
- Unresolved (stuck at the sensor page, a PoW page or a puzzle page, never completed): **0** (sensor 0, PoW 0, puzzle 0); client/edge errors (excluded from rates): 0
- Sensor round trip, browsers (sensor page response -> destination): n=0, p50 n/a, p95 n/a
- Whitelist propagation: 0.5 s (limit 30 s) - PASS - before: DECEIVE

## Human false positives by class and IP class

| class | ip class | n | FP | stuck at sensor |
| --- | --- | --- | --- | --- |

## Detection rate per bot category

| category | n | detected | rate |
| --- | --- | --- | --- |
| declared_agent | 5 | 5 | 100.0% (5/5) |
| spoofed_agent | 5 | 5 | 100.0% (5/5) |
| verified_agent | 5 | 5 | 100.0% (5/5) |

## Caught by layer (bots, dev decisions)

"phase 1:Lx" = decided at the request phase (decisive layer = most positive points); "sensor:Lx" = decided after the sensor phase; "unresolved" = never completed the sensor (no JS / non-browser).

Phases: "phase 1" (request), "sensor", "challenge" (PoW / puzzle verification, L6/L7); layers L1-L8 and ML (`ml.model`). "Caught in M2?" is the M2 edge's result for the same class (m2-report section 4; `n/a` = M3-only feature).

| profile | expected layer | n | detected | caught by | top signals | caught in M2? |
| --- | --- | --- | --- | --- | --- | --- |
| `webbotauth-trusted` | L7 botauth.verified (VetoAllow, request phase); with the list off: botauth.declared | 5 | 5 | phase 1:L1 x5 | l1.asn.datacenter (5), l1.tls.automation_lib (5), l7.botauth.declared (5) | n/a (M3 feature): no Web Bot Auth in M2: a signed agent is just an HTTP client from a datacenter IP (decoyed) |
| `webbotauth-untrusted` | L7 botauth.declared (3.0) | 5 | 5 | phase 1:L1 x5 | l1.asn.datacenter (5), l1.tls.automation_lib (5), l7.botauth.declared (5) | yes: decoyed by L1/L2 in M2 (datacenter, HTTP stack); M3 labels it a declared bot |
| `webbotauth-invalid` | L7 botauth.invalid (2.5) | 5 | 5 | phase 1:L1 x5 | l1.asn.datacenter (5), l1.tls.automation_lib (5), l7.botauth.invalid (5) | yes: decoyed by L1/L2 in M2 |

## Matrix (profile x scenario)

Columns are final outcomes: destination, targeted, decoy, gen_decoy (the edge's generated decoy page), tarpit, block (403), stuck at the sensor / PoW / puzzle page, stuck at the M1 challenge, error (client/edge error, excluded from rates). Scenarios: `{mode}-invisible` = sensor auto, `{mode}-sensor-off` = M1 token flow, `{mode}-none` = no challenge (sensor off); `m3-...` = M3 scenarios (README).

| profile | expected | scenario | n | dest | targeted | decoy | gen_decoy | tarpit | block | stuck_sensor | stuck_pow | stuck_puzzle | stuck_chal | error |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `webbotauth-trusted` | bot | m3-balanced-botauth-off | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `webbotauth-untrusted` | bot | m3-balanced-botauth-off | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `webbotauth-invalid` | bot | m3-balanced-botauth-off | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

## Per-profile rates and top signals

| profile | label | expected | result | top 5 signals (cases fired) |
| --- | --- | --- | --- | --- |
| `webbotauth-trusted` | Web Bot Auth: Ed25519-signed requests from an agent whose host is in AB_BOTAUTH_TRUSTED (datacenter IP) | bot | detected 100.0% (5/5) | l7.botauth.declared (5), l1.tls.automation_lib (5), l1.asn.datacenter (5), l1.ip.flagged (5) |
| `webbotauth-untrusted` | Web Bot Auth: valid signature from an agent that is NOT in the trusted list (an honest, self-identified bot) | bot | detected 100.0% (5/5) | l7.botauth.declared (5), l1.tls.automation_lib (5), l1.asn.datacenter (5), l1.ip.flagged (5) |
| `webbotauth-invalid` | Web Bot Auth: signature made with a key that is not in the agent's directory | bot | detected 100.0% (5/5) | l7.botauth.invalid (5), l1.tls.automation_lib (5), l1.asn.datacenter (5), l1.ip.flagged (5) |

## Layers L1-L8 and ML (detected non-humans)

Decisive = the layer with the most positive points in the deciding phase's score; "fired" = the layer has a positive signal in the final score.

| layer | decisive: request | decisive: sensor | decisive: challenge | fired in final score (cases) |
| --- | --- | --- | --- | --- |
| L1 | 15 | 0 | 0 | 15 |
| L2 | 0 | 0 | 0 | 0 |
| L3 | 0 | 0 | 0 | 0 |
| L4 | 0 | 0 | 0 | 0 |
| L5 | 0 | 0 | 0 | 0 |
| L6 | 0 | 0 | 0 | 0 |
| L7 | 0 | 0 | 0 | 15 |
| L8 | 0 | 0 | 0 | 0 |
| ML | 0 | 0 | 0 | 0 |

## Web Bot Auth

Edge env: `AB_BOTAUTH_TRUSTED` containing the harness trusted agent host = scenario `...-botauth-on` (trusted agent expected: verified, reaches the real destination, no sensor page); not containing it = `...-off` (the same agent is only "declared").

| profile | scenario | n | reached destination | decoyed | signals |
| --- | --- | --- | --- | --- | --- |
| `webbotauth-trusted` | m3-balanced-botauth-off | 5 | 0 | 5 | l7.botauth.declared (5), l1.tls.automation_lib (5), l1.asn.datacenter (5) |
| `webbotauth-untrusted` | m3-balanced-botauth-off | 5 | 0 | 5 | l7.botauth.declared (5), l1.tls.automation_lib (5), l1.asn.datacenter (5) |
| `webbotauth-invalid` | m3-balanced-botauth-off | 5 | 0 | 5 | l7.botauth.invalid (5), l1.tls.automation_lib (5), l1.asn.datacenter (5) |

## Environment notes

- node v26.7.0 on win32/x64; redis redis://localhost:6379/0
- Web Bot Auth key directories: trusted trusted-agent.example.com, untrusted untrusted-agent.example.com (dev CA <repo>\testing\harness\.cache\botauth\ca.pem). Edge env: AB_BOTAUTH_TRUSTED=(not containing the trusted host) SSL_CERT_FILE=<that CA file>.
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
