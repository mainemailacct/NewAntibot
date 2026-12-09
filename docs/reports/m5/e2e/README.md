# T-064a: headed humans, HTTP/3 from real browsers, timing, screenshots (2026-12-08)

Live stack (compose project `antibot`), `AB_ENV=dev`, branch `milestone-3`, edge with the 6c3f1d2 escalation fix. Visible browsers: only harness-launched
Edge, Chrome and Firefox (host installs) with temp profiles, no CDP, closed by PID, profile dirs deleted; no certificate-store or firewall change
(Chromium: `--ignore-certificate-errors-spki-list=<edge SPKI>`; Firefox: the temp profile's own NSS DB, built with `certutil` in a throwaway alpine container).
Raw run output: `runs/*/matrix.{md,json}`, `raw.jsonl`; `analyze-humans.mjs` joins them with the ClickHouse decision events; `summary-humans.mjs` gives the FP table.

## Exact setup and commands
```bash
# env (temporary; .env restored byte-identical afterwards, cmp checked): AB_INTERACTIVE_ENABLED=0 -> 1 (AB_ESCALATE_INTERACTIVE=1 was already set),
# matrix-prep sets AB_DEV_TRUST_TEST_HEADERS=1 (dev hook) and recreates only the edge
bash scripts/matrix-prep.sh --allow-live
# API key (labels:harness + links:read) created with POST /v1/api-keys (cookie login of the seed user), revoked with DELETE /v1/api-keys/:id at the end
export AB_HARNESS_SPKI=<base64 SPKI printed by matrix-prep> AB_HARNESS_ORG_ID=<demo org id> AB_HARNESS_FF_NSS=<dir with cert9.db/key4.db/pkcs11.txt>
# every block: matrix-prep first, then
npm run matrix -w testing/harness -- --edge https://localhost:8443 --redis redis://localhost:6379/0 --allow-headed --skip-whitelist --out <dir> \
  --profiles <p1,p2,..> --scenarios <=exact ids> --n-human <n>
```
Blocks (`--scenarios` accepts `=id` for an exact id since this task; plain ids are prefixes):
| run dir | profiles | scenarios | n |
|---|---|---|---|
| `a-humancost-edge` | human-edge-{default,devtools}-resi | =m3-strict-pow,=m3-balanced-pow | 5 |
| `b-humancost-chrome` | human-chrome-{default,devtools}-resi | same | 5 |
| `c-humancost-ambig` | human-edge-{default-dc,default-mobile,private-dc,devtools-dc}, human-chrome-{default-dc,default-mobile} | same | 5 |
| `d-control-stealth` (headless) | playwright-stealth-headless | same | 3 |
| `e-core` | human-{edge,chrome}-default-resi | =m3-permissive-pow,=m3-strict-interactive,=m3-balanced-interactive | 5 |
| `f-invisible` | human-{edge,chrome}-default-{resi,mobile,dc} | =strict-invisible,=balanced-invisible,=permissive-invisible | 5 |
| `g-variants` | human-{edge,chrome}-{de-ch,dark,small,private,nojs}-resi, human-edge-tracking-strict-resi | =balanced-invisible,=m3-strict-pow | 3 |
| `h-firefox` | human-firefox-{default,rfp}-resi | =strict-invisible,=balanced-invisible,=m3-strict-pow | 5 |
| `j-captcha` | human-{edge,chrome}-default-{dc,resi} | =m3-strict-captcha,=m3-balanced-captcha | 5 |
Captcha block: `node docs/reports/m5/e2e/orgcaptcha.mjs on` (Turnstile published always-pass test keys) before, `... off` after (org setting was `none` before and after).
Timing: `npx tsx docs/reports/m5/e2e/timing.mts docs/reports/m5/e2e/timing-<flow>.json --flow direct|invisible|pow --n 20 --browsers edge,chrome`.
HTTP/3: `... timing.mts h3-chain-127.json --flow direct --n 8 --chain-only --host 127.0.0.1 --browsers edge,edge:h3force,chrome:h3force,firefox` (and the `localhost` variant `h3-chain.json`); NetLogs via the harness profiles `human-{edge,chrome}-{h3alt,h3force}-resi` (`i-h3probe`, `AB_HARNESS_NETLOG_DIR`), summarised with `netlog-summary.mjs`.
Screenshots: `node docs/reports/m5/e2e/screenshots.mjs` (headless Chromium).
Labels: `AB_HARNESS_LABEL_KEY=... node testing/harness/src/scripts/post-labels.mjs <run dir>` for every run dir (0 failed).

## Human FP (316 real-browser runs, blocks a-h; `summary-humans.mjs`)
| cell | n | FP | split |
|---|---|---|---|
| all | 316 | 4 (1.3 %) | sensor 3, no-event 1 |
| residential IP | 184 | 0 | |
| mobile IP | 50 | 1 (stuck_sensor, no decision event) | |
| datacenter IP | 70 | 3 (edge: decoy 2 at the sensor, stuck_pow 1 with DevTools open) | |
| privacy (InPrivate/Incognito, RFP) | 43 | 0 | |
| JS disabled (residential) | 12 | 0 | |
| Firefox (default + RFP, HTTPS, NSS CA) | 30 | 0 | |
M2 comparison (m2-report 4.1): 0/272 (0 %) real browsers excluding JS-disabled on datacenter. Now 1/246 excluding datacenter IPs (one mobile-IP Chrome run that never completed the sensor, no decision event). The datacenter FPs are the harness device artefact (below), not a new rule.
Harness artefacts that matter: all fresh temp profiles on this machine share one device hash, so `l4.device.many_ips` (simulated IPs) and, after earlier decoys, `l4.device.bad_history` fire on Edge (risk 61-99 on datacenter cells; Edge resi + captcha got Turnstile 5/5 from it). Flags are cleared per block, not per case.

## §18.3 human cost (AB_ESCALATE_INTERACTIVE=1, AB_INTERACTIVE_ENABLED=1; blocks a, b, c, e, g)
Positive control (headless, `d-control-stealth`): playwright-stealth 6/6 interactive step, `interactive_reason=escalation`, `l3.auto.cdp` fired. Humans: **0 of 316** got the interactive step, with or without DevTools.
Real browsers served a PoW page: 32 runs, all on datacenter IPs (edge/chrome default, private, DevTools; mobile and residential never: risk too low); 31 solved and reached the destination, 1 `stuck_pow` (Edge, DevTools open, strict, datacenter: the solve ran past the 15 s case timeout).
Why no step: the escalation needs an escalation signal (`l3.auto.cdp`, default `AB_ESCALATE_ON`) and humans never carry it, even with DevTools auto-opened (n = 10 residential + 10 datacenter DevTools runs; 1 `l3.auto.cdp` fire in 316 runs: a **Firefox default** run, strict-invisible, risk 8, see findings).
Real-browser PoW solve (server `pow_ms`, per cell, n = 5): Chrome datacenter 446-588 ms p50 (p95 1.5-2.6 s), Edge datacenter 1.36-1.57 s p50 (p95 1.8-6.8 s), Edge + DevTools open 1.4-1.8 s p50 (p95 4.7-10.7 s).
Puzzle completion: not measurable: no human was served the puzzle, and the harness humans have no input anyway (a served puzzle would end `stuck_puzzle`).
Captcha flow (block j, Turnstile test keys, flow only): 13 real-browser runs were served the Turnstile page (edge: 9, chrome: 4) and all reached the destination (round trip 6.6-7.6 s p50 incl. the widget); decoys in that block (12/40) come from datacenter-IP flag cascades (`l1.ip.flagged`), not from the captcha.
`l6.pointer.linear` / `l6.pointer.synthetic` / `l6.pointer.uncoalesced` / `l6.click.centered` / `l6.drag.robotic`: **fired on 0 of 356 human runs**. Caveat: harness humans produce no pointer input (nobody drives the mouse), so L6 aggregates were absent; this says nothing about real hands. `l8.nav.uniform_timing` fired on 48 runs and `l8.nav.enumeration` on 6 (DevTools + datacenter cell): harness artefacts (one pinned IP per class, repeated runs, favicon 404s).

## HTTP/3 from real browsers (`h3-chain*.json`, `i-h3probe`, `netlog-summary.mjs`)
* Alt-Svc (`Alt-Svc: h3=":8443"; ma=86400`) upgrade only: Edge, Chrome and Firefox (NSS CA) stayed on TCP/TLS for 8 chained requests each (set JA4 = TCP; empty JA4 + `transport: "h3"` = HTTP/3): **no Alt-Svc upgrade** (cause not isolated: a non-public root and/or the SPKI-pin flag; Chromium may not use alternative services for an origin whose certificate was accepted that way).
* Forced QUIC (`--enable-quic --origin-to-force-quic-on=host:8443` + SPKI list): with `localhost` it fails (QUIC session `ERR_CONNECTION_RESET` on the UDP socket, `ERR_QUIC_PROTOCOL_ERROR`; "localhost" tries IPv6 first and Docker publishes UDP on IPv4 only); with `https://127.0.0.1:8443` **Edge and Chrome complete HTTP/3 (8/8 requests each, decision log `transport: "h3"`)**, so a Chromium that trusts the dev cert does speak QUIC to the edge when forced.
* `l1.quic.*`: the `l1quic` collector ran for all 12 captured HTTP/3 requests (capture is on by default), no `l1.quic.profile_mismatch` / `l1.quic.library` fired (a real Edge/Chrome QUIC profile matches). The QUIC profile itself is not stored in the decision event (JA4 is empty on h3), so no profile hash can be reported.
* Firefox: no HTTP/3 (Alt-Svc only; forcing is Chromium-only).

## Timing (`timing-*.json`; hop-server method in the header of `timing.mts`, excludes browser start-up and render)
Edge decision event to destination hit, milliseconds:
| flow | browser | cold p50 / p95 (n) | warm p50 / p95 (n) |
|---|---|---|---|
| link, permissive none (302) | Edge | 13 / 175 (20) | 7 / 1177 (20) |
| link, permissive none (302) | Chrome | 7 / 38 (20) | 3 / 1093 (20) |
| balanced invisible (sensor page, clearance) | Edge | 1153 / 1703 (20) | 6 / 1094 (20) |
| balanced invisible | Chrome | 1029 / 1553 (20) | 3 / 1061 (20) |
| strict `pow`, datacenter IP (sensor page + PoW page) | Chrome | 1857 / 6133 (20) | 3 / 1055 (20) |
| strict `pow`, datacenter IP | Edge | 2667 / 3851 (**8 of 20**) | 8 / 1123 (10) |
Warm = one browser, chained links; the invisible warm hops are near-instant because the clearance cookie of the first hop is accepted. Each warm chain has one ~1.1 s outlier on hop 1 (p95 reflects it; 18/20 warm samples are 3-10 ms). Edge `pow`: 12 of 20 runs were decoyed at the sensor by `l4.device.bad_history` + `l4.device.many_ips` (the shared-device harness artefact after earlier decoys on this machine), so only 8 cold samples; an earlier attempt with rotating datacenter IPs was invalid for the same reason (`timing-pow-rotating-ips-edge-invalid.json`).

## Screenshots
`settings-captcha.png` (External CAPTCHA card, Turnstile test keys), `link-form-captcha-notfound.png` (create dialog: External CAPTCHA + 404 page). **`why-interactive.png` not produced:** the link detail page crashes (see finding 1).

## Findings
1. **Dashboard bug (T-061):** `dashboard/src/app/(app)/links/[id]/page.tsx` calls `useCaptchaAvailable()` after the early loading/error `return`s: React error #310 ("rendered more hooks"), every link detail page shows "This page couldn't load". That page holds the decision log and "Why?". Not fixed (not owned by this task).
2. **Real Firefox fires `l3.auto.cdp`** (1 of 15 default-Firefox runs, risk 8 on an invisible link): on a `pow`/`interactive` link with escalation that would send a real Firefox user to the puzzle. One run only: needs a re-test (T-064b) before the shipped escalation defaults.
3. DevTools open slows PoW (p95 up to 10.7 s) and caused the only timeout.

# T-064b: headed bots, calibration, model (2026-12-08)
Setup as above (`AB_INTERACTIVE_ENABLED=1`, `AB_ESCALATE_INTERACTIVE=1` unless noted; `.env` copy saved first and `cmp`-restored; edge recreated; API key `t064b-harness` created and revoked, 204).
Helper (not in repo): `run.sh <outdir> <profiles> <scenarios> [args]` = `matrix-prep.sh --allow-live` then
`npm run matrix -w testing/harness -- --edge https://localhost:8443 --redis redis://localhost:6379/0 --allow-headed --skip-whitelist --out <abs>/docs/reports/m5/e2e/runs/<outdir> --profiles .. --scenarios .. <args>` (env AB_HARNESS_SPKI / LABEL_KEY / ORG_ID / FF_NSS as in T-064a).
New harness switch: `--clear-flags-per-case` (before every serial case: flag keys + `ab:dh:*`, `ab:kh:*`, `ab:cid:seen:*`), `AB_HARNESS_KEEP_LINKS=1`, human variants `jitless`, `esmoff`.
| run dir | profiles | scenarios | args |
|---|---|---|---|
| k-human-dc-clean | human-{edge,chrome}-default-dc | =m3-strict-pow,=m3-balanced-pow | --n-human 5 --clear-flags-per-case |
| l-/l2-firefox-cdp | human-firefox-default-resi | =m3-strict-pow | --n-human 10 (x2) --clear-flags-per-case |
| m-edge-pow | human-edge-{default,jitless,esmoff}-dc, human-chrome-{default,jitless}-dc | =m3-strict-pow | --n-human 5 --clear-flags-per-case |
| n-bots-esc1 | puppeteer-stealth-headed-m3, playwright-stealth-headed-m3, antidetect-noise-m3, mouse-bezier-headed | strict/balanced pow + interactive | --n 3 --clear-flags-per-case |
| o-bots-esc0 | same | strict/balanced pow | --n 3 --clear-flags-per-case, edge with `AB_ESCALATE_INTERACTIVE=0` |
| p-/p2-ff-after | human-firefox-default-resi | =m3-strict-pow | --n-human 10 (x2), after the l3browser change (edge rebuilt: `docker compose build edge`, `up -d --no-deps edge`) |
| q-control-stealth | playwright-stealth-headless | strict/balanced pow | --n 3 |
Tables: `node docs/reports/m5/e2e/summary-bots.mjs runs/<dir>/*/matrix.json`, `analyze-humans.mjs`. Screenshot: `node docs/reports/m5/e2e/why-shot.mjs` (headless; balanced `pow` link, stealth-like visitor; row shows `challenge puzzle`, `l3.auto.cdp`).
Firefox timing probe: scratchpad `ffprobe.mjs` (plain Firefox, 300 console.debug ratios): p50 0.00, p99 33; 21/300 single ratios >= 6 (Firefox timer clamp makes the base cost 0, floor 0.003 gives ratio 33).
Model: `export_dataset.py --org <demo> --labelled-only` (3089 rows) then `train.py` -> `docs/reports/m5/model/{meta,metrics}.json, report.md` (model files not kept).
