# T-063c: window-free regression matrix on the live M5 stack

Date 2026-12-08, live compose project `antibot`, `AB_ENV=dev`, headless only, harness API key created and revoked afterwards. Host CPU 5-20 % before every block (3 samples each). n = 5 everywhere except run 5 (n = 3). Raw `matrix.md` / `matrix.json` per run are in the sub-directories (`raw.jsonl` not kept). `analyze.mjs` joins a `matrix.json` with the ClickHouse decision events (signal fire counts, interactive step, interactive_reason). Labels were posted for runs 1-4 (0 failed; the first label pass hit the API rate limit, `post-labels.mjs` now retries on 429 and skips request ids that already have a harness label).

Env switches (all restored; `.env` byte-identical to the original, checked with `cmp`, edge recreated): `AB_INTERACTIVE_ENABLED=1`, `AB_DEV_TRUST_TEST_HEADERS=1` (matrix-prep), and `AB_ESCALATE_INTERACTIVE=0` for the second half of run 2 only.

## Run 1: m3-main (`m3-main/`, 171 cases, same `--scenarios m3` and profile set as T-042b except the three Web Bot Auth profiles, which need `AB_BOTAUTH_TRUSTED`/CA wiring: T-042b's declared_agent / spoofed_agent / verified rows are therefore absent)
| category | n | detected | T-042b |
|---|---|---|---|
| **behavior_synthetic** | 85 | **57.6 % (49)** | 28.2 % (24/85) |
| beacon_forgery | 5 | 0 | 0 |
| crawler, scraper, pow_farm, pow_refuser, sensor_forgery, device_key_cloning, credential_abuse | 6-20 each | 100 % | 100 % |
Overall 76.0 % (130/171) vs 63.5 % (the denominators differ: 171 vs 181).

Per profile detected (this run / T-042b): mouse-linear 13/25 (8), mouse-bezier 11/25 (3), mouse-replay 19/25 (6), mouse-hybrid-puzzle 6/10 (7).
Caught by layer (decisive): L1 65 request, L8 5 request, L2 5 sensor + 2 challenge, **L6 12 challenge** (T-042b: 0), L7 35 challenge (23). ML 0.
L6 firing (runs in which the signal fired, 85 mouse runs): `l6.pointer.linear` 18 (mouse-linear 17/25, hybrid 1), `l6.pointer.synthetic` 12 (mouse-linear 11/25, hybrid 1), `l6.pointer.uncoalesced` 51, `l3.auto.cdp` 67. bezier and replay never fire linear/synthetic (as designed, 18.4).
Most of the bezier / replay gain comes from the 18.3 escalation (44 of 85 mouse runs were sent to the interactive step, `interactive_reason` escalation or link) and the puzzle being failed by the harness drag (L7 `puzzle.failed`), not from L6. The harness found no puzzle handle in 3 bezier runs ("puzzle handle not found"), which end as destination or stuck, not as a pass of a real puzzle.
PoW/puzzle pass 26.9 % (18/67) vs 66.2 %; PoW solve p50 654 ms, p95 1477 ms, max 1818 ms (T-042b 270/774/1182; this run's PoW overlaps with parallel browsers; guardrail 1.5 s is at the edge).

## Run 2: stealth headless with PoW (`stealth-esc1/`, `stealth-esc0/`; `pow` links, harness scenarios `m3-strict-pow` / `m3-balanced-pow` added to the two profiles)
| profile | mode | escalation on: outcome | interactive step (reason) | escalation off: outcome | risk |
|---|---|---|---|---|---|
| playwright-stealth-headless | strict | destination 5/5 | 0 | destination 5/5 | 41 |
| playwright-stealth-headless | balanced | **stuck_puzzle 5/5** | 5 (escalation) | destination 5/5 | 41 |
| puppeteer-stealth-headless | strict | decoy 2, destination 3 | 0 | destination 5/5 | 52-69 |
| puppeteer-stealth-headless | balanced | destination 4, stuck_puzzle 1 | 1 (escalation) | destination 5/5 | 50-70 |
Built-in puzzle (no provider). The harness stealth client does not drag, so a served puzzle ends as `stuck_puzzle` (counted as detected). `l3.auto.cdp` fired in 20/20 runs. With escalation off every run reaches the destination (the M3/M4 result); with it on only low-risk runs get the puzzle.
**Finding (not fixed, goes to the supervisor):** `edge/internal/server/pow.go:480` triggers the interactive step only when the post-PoW action is `ALLOW`. Runs with risk 32-41 (action ALLOW) got the puzzle; runs with risk 39-70 whose action was CHALLENGE fell into the "still ambiguous after the cost was paid: fail open" branch (about line 490) and reached the destination. So the escalation is inverted: higher risk gets less friction. In strict mode the thresholds are lower, so nearly no stealth run is escalated (0/10). Fix candidate: include `ActionChallenge` in the case at line 480.

## Run 3: m2-regression (`m2-regression/`, 420 cases, 28 profiles x strict/balanced/permissive invisible)
Detected / bot cases: strict 124/133, balanced 124/134, permissive 105/135; T-042b strict 125/134, balanced 125/135, permissive 105/135. The only differences are 2 client errors (`playwright-webkit-headless` strict goto timeout, `curl-impersonate` balanced connection abort), excluded from the rates. Every profile is otherwise identical to T-042b, including `puppeteer-stealth-headless` 0/15 and `playwright-stealth-headless` 0/15 (invisible links do not issue a PoW, so the 18.3 escalation does not apply). Verified agents (Googlebot range) 15/15 to the destination. No regression.

## Run 4: bot action `notfound` (`notfound/`, `notfound-browsers/`, scenario `balanced-notfound` vs `balanced-invisible` control)
| profile | notfound | control (decoy) |
|---|---|---|
| curl-windows, python-requests-spoofed, ip-datacenter-aws, ip-aws-googlebot-ua, sensor-forge, playwright-chromium-headless | 404, request phase, 5/5 each | decoy 5/5 |
| playwright-firefox / webkit / chromium-stealth-lite | 404 via the later-phase marker (`sensor` BLOCK `bot_404`, then request-phase `bot_404` on the original URL), 5/5 each | decoy at sensor 5/5 |
| ip-residential (header-only probe) | 404 5/5 (same as control: decoyed by the L1/L2 header probe, not by notfound) | decoy 5/5 |
| ip-googlebot-verified | destination 5/5 | destination 5/5 |
| puppeteer-stealth-headless, mouse-linear | destination 5/5 (not a bot verdict) | destination 5/5 |
| curl-impersonate | stuck_sensor 5/5 (never runs JS) | same |
Bot verdicts that ended on the 404: 45/45 (30 at the request phase, 15 via the later-phase marker; every marker case also shows the request-phase `bot_404` event on the second request, reason "404 marker from an earlier bot verdict" is the engine reason text). The header-only residential probe is a harness 'human' probe that the L1/L2 header checks treat as a bot in both scenarios (5/5 in each), so it is not evidence of a notfound side effect. Non-bot traffic (verified Googlebot, stealth bots and mouse-linear that pass) has identical outcomes to the control.
Harness changes: `notfound` BotAction, opt-in scenario `balanced-notfound`, attribution treats a 404 / `bot_404` decision as `block`.
**Googlebot-UA 302 from T-063b, explained:** reproduced with a temporary link (deleted). From the local machine (Node TLS, no verification possible) a Googlebot UA gets risk 48.5 from `l1.tls.automation_lib` alone (the UA claim is not penalised): balanced and strict answer CHALLENGE (sensor page, 200), permissive ALLOW (302 to the destination). It is an ambiguous visitor handled by the mode ladder, not a bot verdict, so `notfound` correctly does not apply. The same request with curl or a Chrome UA gets BLOCK `bot_404` (risk 98-99). Not a bug in notfound. Product note: an unverified crawler UA claim from a non-datacenter IP is not penalised at all.

## Run 5: captcha flow sanity (`captcha-sanity.json`, n = 3 per case)
Turnstile published always-pass test keys on the demo org (setting removed afterwards, links deleted). **This checks routing and events only: the test keys pass every visitor.** `captcha` link (strict): 3/3 captcha page + Turnstile frame, `captcha_status=solved`, destination. §18.3 case (balanced, `pow` link, headless Chromium with automation hidden): 3/3 PoW, then `interactive_reason=escalation` with the Turnstile widget instead of the built-in puzzle (`captcha_provider=turnstile`), solved, destination.

## What M5 closed
- `mouse-linear` is now seen by L6 (`pointer.linear` 17/25, `synthetic` 11/25; T-042b 0); L6 is decisive for 12 cases.
- behavior_synthetic detection 28.2 % -> 57.6 %.
- `notfound` works end to end (request phase byte-identical 404 and the later-phase marker); captcha provider routing works for both link and escalation.
- No regression on the 28 M2 profiles.

## Still open
- Stealth headless (puppeteer / playwright stealth) still reaches the destination: 0/15 on invisible links; on `pow` links only 11/20 get the puzzle, and the escalation misses exactly the higher-risk runs (pow.go:480).
- `mouse-bezier` / `mouse-replay` are caught only by the puzzle, not by L6 (human-shaped paths); L6 on real humans is still unmeasured (T-064).
- beacon_forgery 0/5, ML 0 (no model deployed).
- Web Bot Auth rows were not re-run here.
- Sensor round trip p50 650-1155 ms (cold profiles) above the 500 ms target; PoW p95 1477 ms close to the 1.5 s guardrail under parallel load.
