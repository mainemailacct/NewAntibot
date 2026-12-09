# testing/harness

Synthetic bot/human harness that drives many client types against the edge and writes the
**bot-vs-human test matrix** (detection rate per bot class, human false-positive rate, top
signals, whitelist propagation time). It ships with a **mock edge** so the harness mechanics can
be verified without the real Go edge.

## Setup

```bash
npm install                                  # repo root
npm run setup -w testing/harness             # Playwright browsers (chromium, firefox, webkit), Python venv (requests, httpx,
                                             # selenium, curl_cffi), chrome-headless-shell, Docker images, Go client build
                                             # (every step is non-fatal)
npm run setup -w testing/harness -- --with-uc  # + optional undetected-chromedriver (see licences)
```

Optional tools and licences (all installed into the harness's own venv / `node_modules` at setup time, never vendored):

| Tool | Used by | Licence | Notes |
|---|---|---|---|
| `selenium` (+ Selenium Manager downloads chromedriver) | `selenium-chrome-*`, `undetected-chromedriver` | Apache-2.0 | needs host Chrome (or Edge) |
| `undetected-chromedriver` | `undetected-chromedriver` | **GPL-3.0** | only with `--with-uc`; skipped when absent. Not redistributed |
| `curl_cffi` | `curl-impersonate` | MIT | Chrome TLS/HTTP2 fingerprint, no JS |
| `puppeteer-extra`, `puppeteer-extra-plugin-stealth`, `playwright-extra` | `puppeteer-stealth-*`, `playwright-stealth-*` | MIT | `optionalDependencies` of the harness |
| Playwright WebKit | `playwright-webkit-headless` | Apache-2.0 | `playwright install webkit` |
| Firefox / Brave | `human-firefox-*`, `human-brave-*` | MPL-2.0 / MPL-2.0 | host installs, detected by path; skipped when missing |

Generated tool state (`.venv/`, `.browsers/`, `.cache/`, `reports/`) is gitignored. Anything that
cannot run on the host is **skipped at runtime with a reason** (listed in the report's environment notes).

## Usage

```bash
# against the real edge (needs AB_DEV_TRUST_TEST_HEADERS=1, AB_DEV_DEBUG=1, AB_ENV=dev)
npm run matrix -w testing/harness -- --edge https://localhost:8443 --redis redis://localhost:6379/0 --out testing/harness/reports

# against the bundled mock edge, isolated Redis DB, non-default ports
npm run matrix -w testing/harness -- --mock-edge --redis redis://localhost:6379/13 --outcome-port 7171 --n 2

npm run matrix -w testing/harness -- --list            # profiles + scenarios
npm run mock-edge -w testing/harness -- --port 8444 --redis redis://localhost:6379/13
npm run selftest -w testing/harness                     # window-free: M2 reduced matrix + M3 pass against the mock edge (Redis DB 11 or 13)
npm run selftest -w testing/harness -- --m3-only        # only the M3 pass (about 4 min)
npm run selftest -w testing/harness -- --human --allow-headed     # + normal-launch Edge/Firefox variants (OPENS WINDOWS: needs --allow-headed)
npm run selftest -w testing/harness -- --m2-browsers    # + Selenium / stealth bots (headed ones are skipped unless --allow-headed)
```

### Running the Milestone 2 matrix (T-027)
```bash
# real M2 edge (AB_ENV=dev AB_DEV_TRUST_TEST_HEADERS=1 AB_DEV_DEBUG=1); links get protection.sensor from the scenario
npm run matrix -w testing/harness -- --edge https://localhost:8443 --redis redis://localhost:6379/0 \
  --profiles human-,selenium,puppeteer-stealth,playwright-,antidetect,ua-spoof,tz-lang,curl-impersonate,sensor-,undetected \
  --scenarios strict-invisible,balanced-invisible,permissive-invisible,balanced-sensor-off --n 3 --n-human 2
```
Scenarios: `{mode}-invisible` = `protection.sensor: "auto"` (two-phase flow), `{mode}-sensor-off` = M1 token flow, `{mode}-none` =
`challengeType: none` (forces the sensor off); opt-in (only when named): `balanced-block`, `balanced-tarpit`, `balanced-targeted`.

Options: `--n` (repeats, default 5), `--n-human` (default 2), `--profiles a,b` / `--scenarios a,b`
(ids or prefixes), `--outcome-port` (default 7070), `--concurrency`, `--manual`, `--skip-whitelist`,
`--timeout`, `--data-dir`, `--docker-host`.

### How a run works
1. For every (profile x scenario x repeat) a unique link `ab:link:_default:{slug}` is written to Redis
   (+ `ab:linkid:*`, `link.upsert` published). Destination `http://localhost:{outcomePort}/dest/{run}/{slug}`,
   decoy `.../decoy/{run}/{slug}`. All keys are removed at the end (and `link.delete` published).
2. The client hits `{edge}/{slug}`. The **outcome server** records dest/decoy hits (works for browsers
   we cannot instrument). Non-browser clients do not follow redirects; their `Location` is used.
3. Attribution combines the HTTP response, outcome hits and `GET /__ab/dev/decisions?slug=` (action,
   risk, category, signals). Without the dev hook, actions are derived from HTTP only.
4. Output in `reports/{timestamp}/`: `matrix.md`, `matrix.json`, `raw.jsonl` (no raw IPs or UAs).

### Two-phase classification (M2)
Every run ends in exactly one **outcome**: `destination`, `targeted`, `decoy`, `tarpit`, `block` (403), `stuck_sensor`
(stayed on the sensor page / never completed), `stuck_challenge` (M1 token page, never passed), `error` (client/edge error, excluded from rates).
- The **sensor page** is recognised by an HTML `<script>` whose URL starts with `/__ab/s/` (no separate marker, architecture 15.13); the M1 token page by its
  `/__ab/c/` / `data-ab-challenge` markers. Where the client ended up comes from the outcome server (`/dest/`, `/targeted/`, `/decoy/`).
- From `/__ab/dev/decisions` the request-phase entry gives the action, the sensor-phase entry (same `requestId`) the final risk and signals.
  The harness waits for the sensor entry before attributing.
- **Per-layer attribution**: for every detected bot, the deciding phase (phase 1 vs sensor) and the layer with the most positive points
  in the deciding score (plus the layers that only appear in the sensor-phase score); rendered as "Caught by layer" in `matrix.md`.
- **Sensor round trip** (browser profiles only): sensor page response (client timestamp when instrumented, else the request-phase decision timestamp)
  until the destination hit; reported as p50/p95, target p50 < 500 ms. Includes no browser start-up time.

### Definitions
- **Detection (bot)**: the bot did *not* reach destination/targeted (decoy, tarpit/403, stuck at the sensor or challenge). `stuck_sensor` is also
  counted as the dashboard's *unresolved* and reported separately.
- **False positive (human)**: anything except `destination`/`targeted` (decoy, tarpit, 403, stuck at sensor/challenge) or an interactive challenge.
  Errors are excluded from the rates. The headline rate covers **real, non-automated browsers** only and is split into
  *normally launched* / *privacy* (InPrivate/Incognito, tracking prevention, Firefox RFP, Brave) / *JavaScript disabled* and by IP class.
  `automation` rows (the M1 Playwright "scripted humans") are expected to be **detected** in M2 and reported as detection;
  `probe` rows (header-only residential/mobile IP clients, no JS) are reported apart and normally end as `stuck_sensor`.
- Buckets (legacy view): ALLOW, WHITELIST, CHALLENGE->passed, CHALLENGE->stuck, SENSOR->passed, SENSOR->stuck, DECEIVE, BLOCK, ERR.
- **Whitelist propagation**: `SADD ab:whitelist:cidrs:{orgId} ip/32` (per-org; key derived in `whitelistKey()`), `INCR ab:whitelist:version`, `PUBLISH ab:config:events {"type":"whitelist.changed","orgId":...}`, then
  poll an AWS-IP click until the decision is `WHITELIST`; must be <= 30 s. The entry is removed afterwards.

## Profile catalogue
Run `--list` for the authoritative list. Groups: `tool`, `automation`, `ip`, `human`, `verified`.

| Group | Profiles |
|---|---|
| tool | `curl-windows`, `curl-linux-docker` (curlimages/curl via `--connect-to` to `host.docker.internal`), `wget-busybox-docker` (alpine), `python-requests-default/-spoofed`, `python-httpx-h2-chrome` (HTTP/2, full Chrome headers), `go-nethttp-spoofed` (own `go.mod` in `clients/go`), `node-fetch-default/-spoofed`, `axios-default` |
| automation | `puppeteer-headless-shell`, `playwright-chromium-headless` (new headless), `playwright-chromium-stealth-lite` (UA + `sec-ch-ua` overridden), `playwright-firefox-headless` |
| ip (header `X-AB-Test-Client-IP`, Chrome-like headers) | `ip-datacenter-{aws,gcp,azure,hetzner,digitalocean}`, `ip-residential`, `ip-mobile`, `ip-tor-exit`, `ip-aws-googlebot-ua` (bot), `ip-googlebot-verified` (expected: verified agent reaches the real destination) |
| human | `human-edge-normal`, `human-chrome-normal` (plain OS processes: temp `--user-data-dir`, `--no-first-run --no-default-browser-check --new-window`, small window, no CDP/automation; closed after the outcome; `--ignore-certificate-errors` is the only extra flag, for the self-signed dev cert), `human-scripted-chromium-headed`, `human-scripted-firefox-headed` (`human_scripted`: Playwright headed, local landing page `/landing/{slug}`, human-like mouse path), `human-manual` (`--manual`: prints links, waits for you) |

**M2 bots** (expected detecting layer is part of the profile metadata and the "Caught by layer" table; browser bots reach the edge through the
as-ip hook with a residential test IP so L1 does not decide alone):

| Profile | Expected layer |
|---|---|
| `selenium-chrome-headless` / `-headed` | L3 sensor: `navigator.webdriver`, `cdc_*` globals |
| `undetected-chromedriver` (optional) | L3 CDP/native tamper, L5 consistency; may evade |
| `puppeteer-stealth-headless/-headed`, `playwright-stealth-headless/-headed` | L3 CDP side effects, native tamper, headless artifacts |
| `playwright-webkit-headless`, `playwright-firefox-headless`, `playwright-chromium-headed` | L3 `navigator.webdriver` / automation globals |
| `antidetect-noise` | L4 canvas noise + L3 native tamper |
| `ua-spoof-iphone-on-desktop` | L5 UA vs platform/uaData |
| `tz-lang-spoof` (datacenter IP) | L1 datacenter ASN + L5 timezone/language |
| `curl-impersonate` (curl_cffi) | passes L1/L2; ends `stuck_sensor` (never runs JS) |
| `sensor-forge` | L5 TLS-vs-claimed-Chrome, L2 consistency (clean-Chrome payload encrypted with the page key) |
| `sensor-replay` | single-use ticket: `l3.sensor.invalid` (VetoBot) |

**M2 humans** (`human-{edge,chrome,firefox,brave}-{variant}-{resi|mobile|dc}`): ordinary OS processes, temp profile (`--user-data-dir` / Firefox
`-profile` with `user.js`), no CDP, no automation flags, closed and deleted afterwards. The start page is the dev hook
`/__ab/dev/as-ip?ip=<test ip>&next=/<slug>` (sets the `__ab_test_ip` cookie), the outcome is read from the destination/decoy server.
Variants: `default`, `de-ch` (`--lang=de-CH` + Accept-Language pref), `dark` (`--force-dark-mode`), `small` (420x720 window), `private` (`--inprivate` / `--incognito`),
`tracking-strict` (Edge, preference written to the temp profile: **best effort**, the pref name could not be verified on this host),
`rfp` (Firefox `privacy.resistFingerprinting=true`), `nojs` (JavaScript disabled via profile preference + `--blink-settings=scriptEnabled=false`; expected
allowed on permissive/balanced, may be decoyed on strict; the mock page offers a `<noscript>` meta refresh to `/__ab/s/nojs`, if the real page only has a
link the harness human cannot click it and the run ends `stuck_sensor`). Datacenter IPs only for `default`, `private` and `nojs` (VPN / cloud-desktop users).
Brave and Firefox are detected by install path and skipped when missing. Firefox has no `--ignore-certificate-errors`: against a self-signed dev
certificate the run ends without an outcome (`error`, excluded from rates) unless the certificate is trusted by the OS/profile. The mock edge can therefore
serve plain HTTP (`--mock-edge --mock-http`, selftest `--http`), which is how the Firefox profiles (default, RFP) were verified. Against the real edge use
a dev certificate whose CA is in the Windows root store: the Firefox temp profile sets `security.enterprise_roots.enabled` so it trusts that store (not verifiable against the mock, whose self-signed cert is not in the store).
Round-trip numbers come from cold temp profiles (browser/GPU process start-up is included), so they are an upper bound for a warm browser.

IP sources: `data/feeds/tor*.txt` for Tor if present; residential/mobile/datacenter candidates come from
the documented table in `src/ip-data.ts` and, when `data/dbip-asn-lite.mmdb` exists, are filtered by ASN organisation.
The normal-launch human driver is implemented for Windows hosts only (skipped elsewhere).

## Mock edge
`src/mock-edge.ts`: HTTPS (self-signed via `selfsigned`), Redis link lookup, whitelist (pub/sub + 2 s version poll),
toy rules (tool/headless UA -> decoy, datacenter/Tor IP -> challenge, Googlebot verification, residential trust),
the invisible JS-token interstitial (`/__ab/c/verify`), `X-AB-Debug` and `/__ab/dev/decisions`. M2 emulation (`src/mock-sensor.ts`):
the two-phase flow with `protection.sensor` (auto/always/adaptive/off), the sensor page (CSP nonce, SRI, `<noscript>` fallback) and a real
sensor script that collects a subset of the 15.3 payload and posts the AES-256-GCM envelope to `/__ab/s/collect`, tickets (HMAC, 60 s, single use),
`/__ab/s/ping`, `/__ab/s/nojs`, a clearance cookie, targeting (catch-all rule -> `targeted`), bot action decoy/block/tarpit, and the dev hook `/__ab/dev/as-ip`.
Sensor rules are configurable (`sensorWeights` option, 0 disables a rule). It validates the harness only, not detection quality.

## Adding a profile
Append an object to `PROFILES` in `src/profiles.ts` (`id`, `label`, `expected`, `category`, `group`, optional `ips`,
`serial`, `maxN`, `scenarios`, a `probe(root)` returning `{ok, reason}` and `run(ctx)` returning a `ClientResult`).
Reuse runners in `src/clients/`. Add the id to `test/profiles.test.ts` if it is mandatory.

## Tests
`npm test -w testing/harness` (Vitest: profiles, attribution, report math incl. FP definition, mock rules, LinkConfig
schema validity), `npm run lint|typecheck -w testing/harness`, `npm run selftest -w testing/harness`.
`npm run selftest` asserts every outcome type except `error` (covered by the attribution unit tests) against the mock edge.
Safety: use Redis DB 11 (T-040) or 13 for self-tests and non-default ports while developing. The self-test is window-free (`headless: true` browsers
only); docker-based tool profiles run only with `--docker`.

## Notes
- If `npm run setup` leaves `.browsers/chrome-headless-shell/win64-*` without `chrome-headless-shell.exe` (zip extraction
  can stall on Windows), extract the downloaded zip there with `C:\Windows\System32\tar.exe -xf`.
- Verified on this host: Edge normal-launch driver against the mock edge (window opened, outcome recorded, process tree
  killed and temp profile removed).

## Milestone 3 (T-040): behaviour, challenge, deception, Web Bot Auth and credential-abuse profiles

Contracts: architecture section 16 (ladder 16.1, L6 16.2, PoW / device key / variants / Web Bot Auth 16.3, traps 16.4, beacon / conversions 16.6,
credential abuse 16.7). Everything below is exercised end to end against the **mock edge** (`npm run selftest`); what needs the real edge or API is
listed at the end.

### Window-free by construction
Every profile declares `headed: boolean` (`npm run matrix -- --list` shows `HEADED` / `window-free`). The runner:
* default (`--window-free`): **skips** headed profiles; each shows up as `skipped (headed)` in the log, in `env.skipped` and in the report section "Skipped (headed)";
* `--no-window-free` without `--allow-headed`: **refuses** (`refusing to run N headed profile(s) without --allow-headed: ...`, exit 2);
* `--allow-headed`: runs them, after printing the list of headed profiles and the estimated wall time. `--plan` prints the same estimate without running anything.

Headed = real-browser humans (`human-*`), `browser-datacenter-ip`, `*-headed` bots, `antidetect-noise`, `ua-spoof-iphone-on-desktop`, `tz-lang-spoof`,
`undetected-chromedriver` and the four M3 variants `puppeteer-stealth-headed-m3`, `playwright-stealth-headed-m3`, `antidetect-noise-m3`, `mouse-bezier-headed`.
Every browser the window-free profiles start is `headless: true` and is closed in a `finally`.

### M3 profiles (all window-free unless stated)
| Profile | Simulates | Expected detection (layer, phase) |
|---|---|---|
| `mouse-linear` | headless Chromium (UA / client hints normalised, automation switches hidden), straight constant-speed CDP mouse moves + click on the PoW wait and the puzzle drag | L3 `cdp` escalates to PoW (16.1 step 2a), then L6 `pointer.linear` / `uncoalesced` / `click.centered`, challenge phase |
| `mouse-bezier` | same, ghost-cursor-style cubic Bezier (ease, jitter, overshoot; own implementation in `clients/trajectory.ts`) | only `l6.pointer.uncoalesced` (0.8): expected to pass PoW; the puzzle drag is judged in strict + interactive |
| `mouse-replay` (`input-replay`) | replays one recorded trajectory verbatim (`testdata/trajectory-human-1.json`, a **synthetic stand-in** committed for byte-identical replays: no human was recorded) | as `mouse-bezier`; identical replays are a candidate for a replay detector (not in 16.9) |
| `mouse-hybrid-puzzle` | Bezier mouse during the PoW wait, **straight** drag at the puzzle | L6 `drag.robotic` + L7 puzzle, challenge phase (second round) |
| `pow-farm` | parses the PoW page, solves natively in Node (SHA-256 / argon2id), posts at once (datacenter IP, sensor off) | L7 `pow.too_fast`, challenge phase |
| `pow-refuser` | fetches the PoW page, never runs the challenge | unresolved (`stuck_pow`: challenge page served, no challenge-phase event) |
| `honeypot-crawler` | follows every anchor of the sensor / challenge page (hidden ones too), then the link again | L8 `honeypot.hit` (VetoBot), request phase of the second request |
| `enumeration-scraper` | 16 sequential 404 slug probes, then the real link | L8 `nav.enumeration`, request phase |
| `canary-clicker` | opens the canary link | L8 `canary.hit` (VetoBot), request phase |
| `webbotauth-trusted` / `-untrusted` / `-invalid` | RFC 9421 Ed25519 signatures (`@authority`, `signature-agent`, tag `web-bot-auth`) from a local HTTPS key directory; untrusted = a second directory not in the trusted list; invalid = trusted host, wrong key | `botauth.verified` (VetoAllow, no sensor page) / `declared` (3.0) / `invalid` (2.5), request phase |
| `credential-stuffer`, `password-sprayer` | many accounts from one source / one password over many accounts against `POST /v1/risk/login` (API key `risk:write`) | stuffing / spray / velocity flags, first flag attempt reported |
| `credential-stuffer-platform`, `password-sprayer-platform` | the same against `POST /v1/auth/login` of an **isolated** API (`--api-platform-login`) | login throttling, spray counters (16.7) |
| `beacon-forger` | takes the click id from a real redirect, POSTs fabricated (too perfect) beacons for it, a replay and a forged cid | L6 on the post-hoc `behavior` event; replay / forged cid ignored; **detected = beacon verdict bot** (the redirect already happened) |
| `variant-forger` | the forged clean-Chrome payload with a wrong variant / bad VM token (alternating) | L3 `sensor.invalid` (VetoBot), sensor phase |
| `key-cloner` | one persistent profile (one IndexedDB device key) across rotating UA family, timezone, locale, hardware numbers, canvas noise | L7 `key.fp_drift` (needs >= 3 runs: `--n 3` or more) |
| **headed, defined only:** `puppeteer-stealth-headed-m3`, `playwright-stealth-headed-m3`, `antidetect-noise-m3`, `mouse-bezier-headed` | the M2 evasion clients against PoW / puzzle scenarios (the M2 headed batch passed them 0/9) | L3 `cdp` -> PoW (escalation floor), then L6 / L7 |

Human profiles (`human-*`, headed, **defined only**) gained the M3 scenarios `m3-strict-pow`, `m3-balanced-pow`, `m3-permissive-pow`, `m3-balanced-interactive`,
`m3-balanced-pow-tracking`. Honest limits: harness humans are ordinary browsers started by a script on a machine nobody is touching, so they produce
**little or no input**; absence of input must never be suspicious (16.2) and L6 human-side evidence only comes from the headed batch with a person at the
keyboard and from the Apple check. In the tracking scenario the destination is a **beacon landing page** (the outcome server embeds `/__ab/b.js` and fires
`pagehide` itself after 2.5 s so the single beacon is sent before the browser is closed; browsers stay `lingerMs` = 3.2 s).
Fix-list item 20: in M3 scenarios every human profile keeps **one** simulated IP (`ipFor`, pinned to the first of its class) and the report counts
`l4.device.many_ips` on human runs and tags it as a harness artefact.

### M3 scenarios (`--scenarios m3`, or ids / `m3-` prefixes; never part of the default matrix)
`m3-{strict,balanced,permissive}-{invisible,pow,interactive}` (interactive needs `AB_INTERACTIVE_ENABLED=1`; permissive never gets the puzzle),
`m3-{strict,balanced}-pow-sensor-off` (PoW straight from the request phase), `m3-balanced-pow-tracking` and `m3-permissive-tracking`
(`tracking {clickId, beacon}` on the link), `m3-balanced-canary` (`canary: true`), `m3-balanced-gendecoy` and `m3-balanced-gendecoy-sensor-off`
(no decoy URL on the link: the edge's generated `/__ab/d/<seed>` page), `m3-balanced-botauth-on` / `-off` (the edge's `AB_BOTAUTH_TRUSTED` contains / does not
contain the harness trusted agent host; on the real edge a run declares its env with `--botauth-trusted on|off` and scenarios of the other state are
skipped; the **mock edge switches the list per scenario**), `m3-credential` (no link request; the credential profiles). An M3 scenario only runs on profiles that
name it (`profile.scenarios`); in the `-off` scenario the ground truth of `webbotauth-trusted` becomes `bot`.

### Classification and report
* New outcomes: `stuck_pow`, `stuck_puzzle` (challenge page served, no verdict: counted as **unresolved**, like `stuck_sensor`), `decoy_generated`
  (`/__ab/d/` reached: Location / final URL / a decoy without any outcome-server hit when the link has no decoy URL). Detection counts all of them.
* Per run the decisions of the request named by `X-AB-Debug req=` are grouped; the **deciding phase** (request / sensor / challenge) and the decisive layer
  (L1-L8, `ML` = `ml.model`) come from the phase that decoyed or issued the page; honeypot / `behavior` events never change the verdict. The post-hoc
  **beacon verdict** (>= 3 positive L6 points or risk >= 70 = bot, `l6.input.natural` = human, else unknown) is reported apart.
* Report additions: caught-by-layer with phase `challenge` and the column **"caught in M2?"** (`src/m2-baseline.ts`, numbers from `docs/reports/m2-report.md`
  section 4; `n/a` = M3-only feature), table L1-L8/ML by deciding phase, unresolved split sensor / PoW / puzzle, PoW / puzzle pass rate (all, humans, bots),
  **human escalation rate** (humans served a PoW or puzzle: friction, never a block), PoW solve-time distribution (server `pow_ms` of the challenge decision, else the
  client's own measure; guardrail 1.5 s p95), beacon verdicts, conversions by verdict, credential abuse (attempts, first flag), Web Bot Auth, traps, skipped (headed).
* **Simulated conversions**: runs that carry a click id to the destination send a pixel (`GET /__ab/px`) or a postback (`POST /v1/conversions`, API key) - humans
  always, bots every other run (a bot that converts is the fraud case); `--no-conversions` disables.
* **Labels**: `src/scripts/post-labels.mjs` posts ground truth for every case of an M3 run too (bots, humans; `webbotauth-trusted` in the `-off` scenario
  as bot; verified agents, header-only probes and credential runs are not labelled; add `--dry-run` to count). Weak labels (`honeypot`, `canary`, `conversion`)
  come from the edge, not from the harness.
* **Flags**: against the real edge the runner deletes the IP-/device-keyed flag keys (`ab:ip:flag*`, `ab:hp:*`, `ab:nav:*`, `ab:decoy:d:*`) before and after the run
  (`--no-clear-flags` to keep them). The L8 profiles use dedicated residential address pools (`honeypot-crawler` orange, `enumeration-scraper` swisscom,
  `canary-clicker` dtag), so they never poison other profiles' IPs; HTTP bots use Node's TLS stack and may be caught earlier by L1/L2/L5 than by the L8 signal under test
  (the layer table shows where).

### Web Bot Auth against the real edge
The runner starts two HTTPS key directories (`/.well-known/http-message-signatures-directory`, JWKS, `Cache-Control: max-age=300`) with a self-signed
certificate cached in `.cache/botauth/ca.pem` (trusted **only** by pointing the edge process at that file: no certificate-store or firewall change).
Edge env: `AB_BOTAUTH_TRUSTED=<trusted host:port>` (printed in the report notes), `AB_BOTAUTH_FETCH=1`, `SSL_CERT_FILE=<path of ca.pem inside the edge container>`
(Go reads it on Linux). Use a fixed port (`--botauth-port 7443`; the untrusted directory is port+1) and `--botauth-host host.docker.internal` for the docker edge.
The agent sends an unsigned-equivalent warm-up request first (the edge fetches the directory in the background and never blocks on it), waits 0.9 s and signs again.

### Credential-abuse profiles
Need `--api http://localhost:4000 --api-key <key with scopes risk:write + conversions:write>` (`AB_HARNESS_API_KEY`). The platform-login variants need
`--api-platform-login` and must point at an **isolated** API (databases `ab_t040*`, Redis DB 11, ephemeral port), never the live stack. Usernames are random per case,
passwords are random strings, source addresses are TEST-NET-2 documentation addresses, risk requests carry only an opaque fingerprint.

### Commands
Window-free matrix (T-042; real edge or `--mock-edge`; about 25 min at n=5 on this host: 75 browser cases x ~9 s dominate, the HTTP profiles take ~5 min; check with `--plan`):
```bash
npm run matrix -w testing/harness -- --edge https://localhost:8443 --redis redis://localhost:6379/0 --window-free \
  --scenarios m3 --profiles mouse-,pow-,honeypot-crawler,enumeration-scraper,canary-clicker,webbotauth-,credential-,password-,beacon-forger,variant-forger,key-cloner \
  --n 5 --botauth-trusted on --botauth-port 7443 --botauth-host host.docker.internal \
  --api http://localhost:4000 --api-key $AB_HARNESS_API_KEY --out testing/harness/reports
# second pass for the "trusted list off" scenarios (edge restarted without the harness host in AB_BOTAUTH_TRUSTED):
#   ... --botauth-trusted off --profiles webbotauth- --scenarios m3-balanced-botauth-off
```
Headed batch (a person at the machine, `--allow-headed`; about 100 min at n=5 / n-human=3; run `--plan --allow-headed` for the exact numbers of your selection):
```bash
npm run matrix -w testing/harness -- --edge https://localhost:8443 --redis redis://localhost:6379/0 --allow-headed --scenarios m3 \
  --profiles human-edge-default-,human-chrome-default-,puppeteer-stealth-headed-m3,playwright-stealth-headed-m3,antidetect-noise-m3,mouse-bezier-headed \
  --n 5 --n-human 3 --out testing/harness/reports
```

### What only the real edge / API can verify (T-041)
The real PoW / puzzle pages (the harness solves from the ticket and drags `[data-ab-handle], #ab-handle, [role=slider], input[type=range]`), the real challenge
client's L6 aggregates and PoW timings (`pow_ms` distribution on real hardware), polymorphic sensor + device key + VM token (the mock re-implements them), the real
escalation floor (`l3.auto.cdp` -> PoW), nav / honeypot / canary thresholds and flag TTLs, Web Bot Auth directory fetching with the edge's CA trust, `ab:cid` / beacon
`Origin` handling, ClickHouse rows for beacons / conversions / login risk, `ml.model` contributions, `/v1/risk/login` and platform-login limits, the alert rules.
