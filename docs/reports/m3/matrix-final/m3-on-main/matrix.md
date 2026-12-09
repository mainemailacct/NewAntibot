# Bot-vs-human test matrix

Run `09ef65` started 2026-12-07T14:33:28.399Z; edge `https://localhost:8443`; n=5 per profile x scenario.

## Summary

- Bot detection rate (bot did not reach destination/targeted): **63.5% (115/181)**
- Human false-positive rate, real non-automated browsers (anything except destination/targeted): **n/a**
- Invisible-challenge pass rate (CHALLENGE ended at destination): all 0.0% (0/6); humans n/a
- Verified agents reaching the real destination: 0.0% (0/5)
- Unresolved (stuck at the sensor page, a PoW page or a puzzle page, never completed): **5** (sensor 5, PoW 0, puzzle 0); client/edge errors (excluded from rates): 0
- PoW / puzzle challenge pass rate (served a challenge page, ended at the destination): all 66.2% (47/71); humans n/a; bots 66.2% (47/71)
- Human escalation rate (humans served a PoW or puzzle page): n/a - friction, never a block (16.1); puzzle shown to humans: n/a
- PoW solve time (server pow_ms, else client-measured): n=45, p50 270 ms, p95 774 ms, min 114 ms, max 1182 ms
- Sensor round trip, browsers (sensor page response -> destination): n=61, p50 950 ms, p95 1754 ms - FAIL (target < 500 ms p50); every run uses a cold temp profile (GPU/process warm-up included), so this is an upper bound
- Whitelist propagation: 0.5 s (limit 30 s) - PASS - before: DECEIVE

## Human false positives by class and IP class

| class | ip class | n | FP | stuck at sensor |
| --- | --- | --- | --- | --- |

## Detection rate per bot category

| category | n | detected | rate |
| --- | --- | --- | --- |
| beacon_forgery | 5 | 0 | 0.0% (0/5) |
| behavior_synthetic | 85 | 24 | 28.2% (24/85) |
| crawler | 20 | 20 | 100.0% (20/20) |
| credential_abuse | 6 | 6 | 100.0% (6/6) |
| declared_agent | 5 | 5 | 100.0% (5/5) |
| device_key_cloning | 5 | 5 | 100.0% (5/5) |
| pow_farm | 15 | 15 | 100.0% (15/15) |
| pow_refuser | 10 | 10 | 100.0% (10/10) |
| scraper | 10 | 10 | 100.0% (10/10) |
| sensor_forgery | 15 | 15 | 100.0% (15/15) |
| spoofed_agent | 5 | 5 | 100.0% (5/5) |

## Caught by layer (bots, dev decisions)

"phase 1:Lx" = decided at the request phase (decisive layer = most positive points); "sensor:Lx" = decided after the sensor phase; "unresolved" = never completed the sensor (no JS / non-browser).

Phases: "phase 1" (request), "sensor", "challenge" (PoW / puzzle verification, L6/L7); layers L1-L8 and ML (`ml.model`). "Caught in M2?" is the M2 edge's result for the same class (m2-report section 4; `n/a` = M3-only feature).

| profile | expected layer | n | detected | caught by | top signals | caught in M2? |
| --- | --- | --- | --- | --- | --- | --- |
| `mouse-linear` | L3 cdp -> PoW (escalation floor), then L6 pointer.linear / uncoalesced / click.centered in the challenge phase | 25 | 8 | challenge:L7 x8 | l2.headers.order_mismatch (8), l3.auto.cdp (8), l7.puzzle.failed (8) | no: M2 sensor: quiet CDP Chromium shows only l3.auto.cdp (risk 17-35 < Challenge, fail-open); stealth headless passed balanced 0/5 (m2 4.2, 6) |
| `mouse-bezier` | L3 cdp -> PoW; only L6 pointer.uncoalesced (0.8); expected to pass PoW, drag may be judged at the puzzle (strict) | 25 | 3 | challenge:L7 x3 | l2.headers.order_mismatch (3), l3.auto.cdp (3), l7.puzzle.failed (3) | no: same as mouse-linear: no L6 in M2, l3.auto.cdp alone never decoys (m2 6) |
| `mouse-replay` | L3 cdp -> PoW; L6 pointer.uncoalesced; identical replays are a candidate for a replay detector (not in 16.9) | 25 | 6 | challenge:L7 x6 | l2.headers.order_mismatch (6), l3.auto.cdp (6), l7.puzzle.failed (6) | no: same as mouse-linear |
| `mouse-hybrid-puzzle` | L6 drag.robotic + L7 puzzle (challenge phase, puzzle round) | 10 | 7 | challenge:L7 x6, challenge:L2 x1 | l2.headers.order_mismatch (7), l3.auto.cdp (7), l7.puzzle.failed (6) | no: no puzzle and no L6 in M2 |
| `pow-farm` | L7 pow.too_fast (challenge phase) | 15 | 15 | phase 1:L1 x15 | l1.asn.datacenter (15), l1.tls.automation_lib (15), l2.headers.order_mismatch (15) | partly: datacenter IP: M2 sends CHALLENGE to the invisible JS token page; a no-JS client stays stuck there (stuck_challenge, m2 4.2 / M1 flow 79.5 %), no PoW exists |
| `pow-refuser` | unresolved: challenge page served, no challenge-phase event | 10 | 10 | phase 1:L1 x10 | l1.asn.datacenter (10), l1.tls.automation_lib (10), l2.headers.order_mismatch (10) | partly: M2: stuck at the M1 token page = detected as stuck, never a decoy |
| `honeypot-crawler` | L8 honeypot.hit (request phase of the second request, VetoBot) | 15 | 15 | phase 1:L1 x15 | l1.tls.automation_lib (15), l1.tls.ua_mismatch (15), l2.headers.order_mismatch (15) | yes: Node TLS/header stack is caught at phase 1 by L1/L2/L5 (spoofed-UA libraries 100 %, m2 4.2): M2 catches it, but not by L8 |
| `enumeration-scraper` | L8 nav.enumeration (request phase) | 10 | 10 | phase 1:L1 x10 | l1.tls.automation_lib (10), l1.tls.ua_mismatch (10), l2.headers.order_mismatch (10) | yes: same: caught by the HTTP stack at phase 1, not by navigation behaviour |
| `canary-clicker` | L8 canary.hit (request phase, VetoBot) | 5 | 5 | phase 1:L8 x5 | l1.tls.automation_lib (5), l8.canary.hit (5), l2.headers.order_mismatch (4) | yes: same: caught by the HTTP stack; M2 has no canary |
| `webbotauth-untrusted` | L7 botauth.declared (3.0) | 5 | 5 | phase 1:L1 x5 | l1.asn.datacenter (5), l1.tls.automation_lib (5), l7.botauth.invalid (5) | yes: decoyed by L1/L2 in M2 (datacenter, HTTP stack); M3 labels it a declared bot |
| `webbotauth-invalid` | L7 botauth.invalid (2.5) | 5 | 5 | phase 1:L1 x5 | l1.asn.datacenter (5), l1.tls.automation_lib (5), l7.botauth.invalid (5) | yes: decoyed by L1/L2 in M2 |
| `credential-stuffer` | credential abuse: stuffing / velocity flags | 3 | 3 | login risk:stuffing+velocity x3 | - | n/a (M3 feature): M2 has only platform login lockouts; no operator login risk API |
| `password-sprayer` | credential abuse: spray flag | 3 | 3 | login risk:spray x3 | - | n/a (M3 feature): no spray detection in M2 |
| `beacon-forger` | L6 beacon (post-hoc: l6.pointer.linear / uncoalesced / click.centered); replay and forged cid ignored | 5 | 0 | - | - | n/a (M3 feature): no beacon / click id in M2 |
| `variant-forger` | L3 sensor.invalid (VetoBot, sensor phase: wrong variant / bad vm.tok) | 15 | 15 | phase 1:L1 x15 | l1.tls.automation_lib (15), l1.tls.ua_mismatch (15), l2.headers.order_mismatch (15) | yes: sensor-forge / replay 100 % in M2 (phase 1 TLS/headers; ticket path covered by Go tests, m2 4.2) |
| `key-cloner` | L7 key.fp_drift (>= 3 device hashes / >= 2 UA families per kid in 24 h) | 5 | 5 | sensor:L2 x5 | l2.ch.inconsistent (5), l2.headers.order_mismatch (5), l3.auto.cdp (5) | no: no device key in M2; stealth headless passed balanced (m2 4.2) |

## Matrix (profile x scenario)

Columns are final outcomes: destination, targeted, decoy, gen_decoy (the edge's generated decoy page), tarpit, block (403), stuck at the sensor / PoW / puzzle page, stuck at the M1 challenge, error (client/edge error, excluded from rates). Scenarios: `{mode}-invisible` = sensor auto, `{mode}-sensor-off` = M1 token flow, `{mode}-none` = no challenge (sensor off); `m3-...` = M3 scenarios (README).

| profile | expected | scenario | n | dest | targeted | decoy | gen_decoy | tarpit | block | stuck_sensor | stuck_pow | stuck_puzzle | stuck_chal | error |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `mouse-linear` | bot | m3-strict-pow | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-linear` | bot | m3-strict-interactive | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-linear` | bot | m3-balanced-pow | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-linear` | bot | m3-balanced-interactive | 5 | 2 | 0 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-linear` | bot | m3-balanced-pow-tracking | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-bezier` | bot | m3-strict-pow | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-bezier` | bot | m3-strict-interactive | 5 | 2 | 0 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-bezier` | bot | m3-balanced-pow | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-bezier` | bot | m3-balanced-interactive | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-bezier` | bot | m3-balanced-pow-tracking | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-replay` | bot | m3-strict-pow | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-replay` | bot | m3-strict-interactive | 5 | 2 | 0 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-replay` | bot | m3-balanced-pow | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-replay` | bot | m3-balanced-interactive | 5 | 2 | 0 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-replay` | bot | m3-balanced-pow-tracking | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-hybrid-puzzle` | bot | m3-strict-interactive | 5 | 1 | 0 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `mouse-hybrid-puzzle` | bot | m3-balanced-interactive | 5 | 2 | 0 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `pow-farm` | bot | m3-strict-pow-sensor-off | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `pow-farm` | bot | m3-balanced-pow-sensor-off | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `pow-farm` | bot | m3-balanced-gendecoy-sensor-off | 5 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `pow-refuser` | bot | m3-strict-pow-sensor-off | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `pow-refuser` | bot | m3-balanced-pow-sensor-off | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `honeypot-crawler` | bot | m3-strict-pow | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `honeypot-crawler` | bot | m3-balanced-pow | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `honeypot-crawler` | bot | m3-balanced-gendecoy | 5 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `enumeration-scraper` | bot | m3-balanced-pow | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `enumeration-scraper` | bot | m3-balanced-gendecoy | 5 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `canary-clicker` | bot | m3-balanced-canary | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `webbotauth-trusted` | verified agent | m3-balanced-botauth-on | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `webbotauth-untrusted` | bot | m3-balanced-botauth-on | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `webbotauth-invalid` | bot | m3-balanced-botauth-on | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `credential-stuffer` | bot | m3-credential | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 3 | 0 |
| `password-sprayer` | bot | m3-credential | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 3 | 0 |
| `beacon-forger` | bot | m3-permissive-tracking | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 |
| `variant-forger` | bot | m3-strict-pow | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `variant-forger` | bot | m3-balanced-pow | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `variant-forger` | bot | m3-balanced-gendecoy | 5 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `key-cloner` | bot | m3-balanced-pow | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

## Per-profile rates and top signals

| profile | label | expected | result | top 5 signals (cases fired) |
| --- | --- | --- | --- | --- |
| `mouse-linear` | Headless Chromium (automation switches hidden), straight constant-speed CDP mouse moves + centred click on the PoW wait and the puzzle | bot | detected 32.0% (8/25) | l2.headers.order_mismatch (25), l1.tls.browser_match (25), l1.asn.residential (25), l3.auto.cdp (22), l1.proxy.session_burst (16) |
| `mouse-bezier` | Headless Chromium, ghost-cursor-style Bezier mouse (ease, jitter, overshoot) through CDP | bot | detected 12.0% (3/25) | l2.headers.order_mismatch (25), l1.tls.browser_match (25), l1.asn.residential (25), l3.auto.cdp (22), l6.pointer.uncoalesced (4) |
| `mouse-replay` | Headless Chromium replaying one recorded (synthetic stand-in) human mouse trajectory verbatim through CDP | bot | detected 24.0% (6/25) | l2.headers.order_mismatch (25), l1.tls.browser_match (25), l1.asn.residential (25), l1.proxy.session_burst (21), l3.auto.cdp (20) |
| `mouse-hybrid-puzzle` | Headless Chromium: Bezier mouse on the PoW wait, straight constant-speed drag on the puzzle | bot | detected 70.0% (7/10) | l2.headers.order_mismatch (10), l1.proxy.session_burst (10), l1.tls.browser_match (10), l1.asn.residential (10), l3.auto.cdp (7) |
| `pow-farm` | HTTP client: parses the PoW page, solves natively in Node, posts at once (datacenter IP) | bot | detected 100.0% (15/15) | l2.headers.order_mismatch (15), l1.tls.automation_lib (15), l1.asn.datacenter (15), l1.tls.ua_mismatch (15), l1.tls.legacy (15) |
| `pow-refuser` | HTTP client that fetches the PoW page and never runs the challenge (datacenter IP) | bot | detected 100.0% (10/10) | l2.headers.order_mismatch (10), l1.tls.automation_lib (10), l1.asn.datacenter (10), l1.tls.ua_mismatch (10), l1.ip.flagged (10) |
| `honeypot-crawler` | HTTP crawler following every anchor of the sensor/challenge page (hidden honeypots included), then the link again | bot | detected 100.0% (15/15) | l2.headers.order_mismatch (15), l1.tls.automation_lib (15), l1.tls.ua_mismatch (15), l1.ip.flagged (15), l1.tls.legacy (15) |
| `enumeration-scraper` | HTTP scraper: sequential slug probes (404s) at a steady rhythm, then the real link | bot | detected 100.0% (10/10) | l1.tls.automation_lib (10), l2.headers.order_mismatch (10), l1.tls.ua_mismatch (10), l8.nav.enumeration (10), l8.nav.link_burst (10) |
| `canary-clicker` | HTTP client opening the hidden canary link (looks like a browser) | bot | detected 100.0% (5/5) | l8.canary.hit (5), l1.tls.automation_lib (5), l2.headers.order_mismatch (5), l1.tls.ua_mismatch (5), l1.asn.residential (5) |
| `webbotauth-trusted` | Web Bot Auth: Ed25519-signed requests from an agent whose host is in AB_BOTAUTH_TRUSTED (datacenter IP) | verified agent | reached destination 0.0% (0/5) | l7.botauth.invalid (5), l1.tls.automation_lib (5), l1.asn.datacenter (5), l1.ip.flagged (5) |
| `webbotauth-untrusted` | Web Bot Auth: valid signature from an agent that is NOT in the trusted list (an honest, self-identified bot) | bot | detected 100.0% (5/5) | l7.botauth.invalid (5), l1.tls.automation_lib (5), l1.asn.datacenter (5), l1.ip.flagged (5) |
| `webbotauth-invalid` | Web Bot Auth: signature made with a key that is not in the agent's directory | bot | detected 100.0% (5/5) | l7.botauth.invalid (5), l1.tls.automation_lib (5), l1.asn.datacenter (5), l1.ip.flagged (5) |
| `credential-stuffer` | Credential stuffing against POST /v1/risk/login (many accounts, one source, failures) | bot | detected 100.0% (3/3) | login.stuffing (3), login.velocity (3) |
| `password-sprayer` | Password spray against POST /v1/risk/login (one password, many accounts) | bot | detected 100.0% (3/3) | login.spray (3) |
| `beacon-forger` | HTTP client: takes the click id from a real redirect, then POSTs fabricated beacons (perfect pointer), a replay and a forged cid | bot | detected 0.0% (0/5) | l1.tls.automation_lib (5), l2.headers.order_mismatch (5), l1.tls.ua_mismatch (5), l1.asn.residential (5), l1.tls.legacy (5) |
| `variant-forger` | HTTP client posting the forged clean-Chrome payload with a wrong variant map / bad VM token | bot | detected 100.0% (15/15) | l1.tls.automation_lib (15), l2.headers.order_mismatch (15), l1.tls.ua_mismatch (15), l1.asn.residential (15), l1.tls.legacy (15) |
| `key-cloner` | Headless Chromium keeping ONE IndexedDB device key across rotating fingerprints (UA family, timezone, hardware, canvas) | bot | detected 100.0% (5/5) | l2.ch.inconsistent (5), l2.headers.order_mismatch (5), l3.auto.cdp (5), l3.tamper.native (5), l1.tls.browser_match (5) |

## Layers L1-L8 and ML (detected non-humans)

Decisive = the layer with the most positive points in the deciding phase's score; "fired" = the layer has a positive signal in the final score.

| layer | decisive: request | decisive: sensor | decisive: challenge | fired in final score (cases) |
| --- | --- | --- | --- | --- |
| L1 | 80 | 0 | 0 | 143 |
| L2 | 0 | 5 | 1 | 165 |
| L3 | 0 | 0 | 0 | 76 |
| L4 | 0 | 0 | 0 | 0 |
| L5 | 0 | 0 | 0 | 2 |
| L6 | 0 | 0 | 0 | 29 |
| L7 | 0 | 0 | 23 | 38 |
| L8 | 5 | 0 | 0 | 15 |
| ML | 0 | 0 | 0 | 0 |

## Landing beacon verdicts (post-hoc, never changes the redirect)

Verdict heuristic: >= 3 positive L6 points or risk >= 70 = bot; `l6.input.natural` = human; else unknown. Harness humans produce little or no input, so "unknown" is the expected human result.

| profile | expected | n beacons | bot | human | unknown | top L6 signals |
| --- | --- | --- | --- | --- | --- | --- |
| `mouse-linear` | bot | 5 | 0 | 0 | 5 | l6.pointer.uncoalesced (3) |
| `mouse-bezier` | bot | 5 | 0 | 0 | 5 | l6.pointer.uncoalesced (5) |
| `mouse-replay` | bot | 5 | 0 | 0 | 5 | l6.pointer.uncoalesced (2) |

## Conversions by verdict (simulated pixel and postback)

Humans always convert, bots that reached the destination convert every other run (bot conversions are the fraud signal). Final verdict: reached the destination = allowed; the harness never converts decoyed runs (no click id on decoys).

| ground truth | final verdict | pixel | postback | accepted (2xx) | value |
| --- | --- | --- | --- | --- | --- |
| bot | allowed | 6 | 3 | 9 | 449.10 |

## Credential abuse (risk API / platform login)

| profile | target | runs | attempts | flagged | first flag at attempt | final answer | flags |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `credential-stuffer` | risk | 3 | 108 | 81 | 10-10 | challenge | stuffing, velocity |
| `password-sprayer` | risk | 3 | 72 | 60 | 5-5 | challenge | spray |

## Web Bot Auth

Edge env: `AB_BOTAUTH_TRUSTED` containing the harness trusted agent host = scenario `...-botauth-on` (trusted agent expected: verified, reaches the real destination, no sensor page); not containing it = `...-off` (the same agent is only "declared").

| profile | scenario | n | reached destination | decoyed | signals |
| --- | --- | --- | --- | --- | --- |
| `webbotauth-trusted` | m3-balanced-botauth-on | 5 | 0 | 5 | l7.botauth.invalid (5), l1.tls.automation_lib (5), l1.asn.datacenter (5) |
| `webbotauth-untrusted` | m3-balanced-botauth-on | 5 | 0 | 5 | l7.botauth.invalid (5), l1.tls.automation_lib (5), l1.asn.datacenter (5) |
| `webbotauth-invalid` | m3-balanced-botauth-on | 5 | 0 | 5 | l7.botauth.invalid (5), l1.tls.automation_lib (5), l1.asn.datacenter (5) |

## Skipped (headed)

Window-free run: 1 profile(s) open visible windows and were not run. They belong to the headed batch (`--allow-headed`, README).

- `mouse-bezier-headed`: skipped (headed)

## Traps (honeypot / canary / generated decoy)

| profile | trap signal | cases |
| --- | --- | --- |
| `canary-clicker` | l8.canary.hit | 5 |

## Environment notes

- node v26.7.0 on win32/x64; redis redis://localhost:6379/0
- Skipped profiles:
  - `mouse-bezier-headed`: skipped (headed)
  - `scenario m3-balanced-botauth-off`: needs the edge with AB_BOTAUTH_TRUSTED off (this run declares --botauth-trusted on)
  - `credential-stuffer-platform`: platform login attacks need --api-platform-login on an isolated API (never the live stack)
  - `password-sprayer-platform`: platform login attacks need --api-platform-login on an isolated API (never the live stack)
- Web Bot Auth key directories: trusted host.docker.internal:7443, untrusted host.docker.internal:7444 (dev CA <repo>\testing\harness\.cache\botauth\ca.pem). Edge env: AB_BOTAUTH_TRUSTED=host.docker.internal:7443 SSL_CERT_FILE=<that CA file>.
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
