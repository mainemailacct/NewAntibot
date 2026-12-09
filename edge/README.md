# Edge redirect service

The Go binary (`edge/cmd/edge`) that resolves a short link, asks the decision
engine (`decision/engine`), executes the action and emits one decision event per
hit. Contracts: `docs/architecture.md` §5–§12.

```
GET /{slug}  ->  resolve link (Redis + 5 s cache) -> build RequestContext
             ->  engine.Decide -> 302 destination | interstitial | 302 decoy | tarpit | 403
             ->  decision event -> NATS JetStream (async, bounded, never blocks)
```

## Packages

| Package | Purpose |
|---|---|
| `cmd/edge` | entrypoint (`edge`, or `edge -healthcheck` for the container probe) |
| `internal/config` | env config, Redis link/domain cache (`Store`), per-org whitelist (`Whitelist`, `PrefixSet`; CC-1) |
| `internal/server` | handler, actions, challenge, tarpit, dev routes, metrics, `Run(ctx, cfg, log)` |
| `internal/events` | JetStream async publisher (10 k queue, batching, drop+count) |
| `internal/wire` | collector/enricher assembly (`// WIRE(T-014)` marks what T-014 adds) + `l7.token.clearance` |
| `internal/acme` | on-demand TLS for verified custom domains: CertMagic, Redis storage, SNI selection (T-051; [README](internal/acme/README.md)) |

## Environment variables

`AB_ENV` (dev|prod, default dev) · `AB_IP_HASH_KEY` (required) · `AB_TOKEN_KEY` (required, >= 16 bytes; signs device/challenge/clearance tokens) · `AB_REDIS_URL` (`redis://localhost:6379/0`) · `AB_NATS_URL` (`nats://localhost:4222`) · `AB_DEFAULT_HOSTS` (`localhost,127.0.0.1`) · `AB_DEFAULT_DECOY_URL` · `AB_EDGE_TLS_CERT` / `AB_EDGE_TLS_KEY` (both or neither; without them HTTPS is disabled) · `AB_EDGE_HTTPS_ADDR` (`:8443`) · `AB_EDGE_HTTP_ADDR` (`:8088`) · `AB_EDGE_METRICS_ADDR` (`:9100`) · `AB_DECISION_COLLECTOR_TIMEOUT_MS` (25) · `AB_TRUSTED_PROXIES` (CIDRs/IPs whose `X-Forwarded-For` is honoured, right-most untrusted hop wins) · `AB_TCP_FP_ENABLED` · `AB_TARPIT_MAX` (500) · `AB_EDGE_HSTS` (HSTS value on HTTPS/HTTP/3 responses; prod default `max-age=31536000`, dev off, `off` disables) · `AB_DEV_TRUST_TEST_HEADERS` · `AB_DEV_DEBUG` · `AB_DATA_DIR` · `AB_PUBLIC_BASE_URL`.

Milestone 2: `AB_FP_HASH_KEY` (device-hash HMAC key; derived from `AB_TOKEN_KEY` with a warning when unset) � `AB_SENSOR_DIR` (bundle dir with `manifest.json`, default `./sensor/dist`, `/app/sensor` in the image) � `AB_EDGE_STUN_ADDR` (UDP, default `:3478`; set empty or `off` to disable) � `AB_HOST_PORT_EDGE_STUN` (public UDP port advertised to the page, default 3478) � `AB_RTT_ENABLED` (default 1; compose sets 0; Linux `TCP_INFO` RTT).

`AB_DEV_TRUST_TEST_HEADERS` and `AB_DEV_DEBUG` are forced off (with a startup warning) unless `AB_ENV=dev`.

## On-demand TLS for custom domains (M4, architecture 17.2)

Off by default. With `AB_ACME_ENABLED=1` the edge obtains a certificate on the first handshake for every
**verified** custom domain (`ab:domain:{host}` with `verified=true`); the static `AB_EDGE_TLS_CERT/KEY` stays the
certificate of `AB_DEFAULT_HOSTS`, IP literals and SNI-less clients. Details: [`internal/acme/README.md`](internal/acme/README.md).

| Variable | Meaning |
|---|---|
| `AB_ACME_ENABLED` | `1` to enable (default 0) |
| `AB_ACME_AGREE` | must be `1`: you accept the CA's terms of service |
| `AB_ACME_EMAIL` | operator contact registered with the CA |
| `AB_ACME_CA` | ACME directory URL (default Let's Encrypt **production**) |
| `AB_ACME_CA_ROOT` | PEM file trusted for the CA's API (private CAs such as Pebble) |
| `AB_ACME_STORAGE_KEY` | AES-256 key(s), 64 hex chars or base64, comma separated for rotation (first encrypts); `openssl rand -hex 32` |
| `AB_ACME_RATE_PER_MIN` | new issuances per minute per edge process (default 10) |
| `AB_ACME_HTTPS_PORT` | public HTTPS port used in HTTP->HTTPS redirects (default 443 = omitted) |

Operator setup:

1. **DNS**: every custom domain must resolve (A/AAAA) to the edge's public address; customers verify ownership
   through the API (`_antibot-verify` TXT) before any certificate is requested.
2. **Ports**: the CA validates on **443** (TLS-ALPN-01) and **80** (HTTP-01), so public 443 must reach
   `AB_EDGE_HTTPS_ADDR` and public 80 must reach `AB_EDGE_HTTP_ADDR` (compose: `AB_HOST_PORT_EDGE_HTTPS=443`,
   `AB_HOST_PORT_EDGE_HTTP=80`, or a load balancer forwarding both). With several replicas behind a load
   balancer any replica may answer a challenge (state is in Redis).
3. **Start with Let's Encrypt staging**: `AB_ACME_CA=https://acme-staging-v02.api.letsencrypt.org/directory`
   (untrusted test certificates, generous limits), confirm `tls.state=valid` on `GET /v1/domains`, then remove the
   override to switch to production. Production limits (e.g. 50 certificates per registered domain per week,
   5 failed validations per host per hour) apply; the edge's per-process rate limit and per-host backoff help,
   but do not replace watching `ab_acme_certs_total{result="failed"}`.
4. Keep `AB_ACME_STORAGE_KEY` in your secret store; losing it only forces re-issuance. Rotate by prepending a key.
5. The API reports the state per domain as `tls` (`pending|valid|failed`, `notAfter`, `lastError`, `updatedAt`).

## Routes

| Route | Behaviour |
|---|---|
| `GET /{slug}` | link hit (slug `[A-Za-z0-9_-]{1,64}`, `__ab*` reserved). Unknown/disabled -> neutral 404 |
| `POST /__ab/c/verify` | challenge verification, answers `{"u": url}` |
| `/healthz` | liveness |
| `/readyz` | `{"redis":bool,"nats":bool}`; 503 only when Redis is down (NATS loss only drops events) |
| `/robots.txt`, `/favicon.ico` | `Disallow: /`, 204 |
| `GET /__ab/dev/decisions?slug=&limit=` | dev-only ring buffer (10 k), needs `AB_ENV=dev` + `AB_DEV_DEBUG=1`; responses also carry `X-AB-Debug` |
| `:9100/metrics` | Prometheus |

## Action semantics

- **ALLOW / WHITELIST**: pick the highest-priority matching targeting rule, apply the geo-fence (unknown country is never fenced), merge params per `paramMode` (`destination_wins` default: params already in the destination, e.g. an affiliate ID, are never overwritten; `appendParams` only added when absent), `INCR ab:link:clicks:{id}`. Only http/https URLs are ever emitted; an unusable destination falls back to `fallbackUrl` then the decoy.
- **DECEIVE**: 302 to the decoy (`protection.decoyUrl ?? domain.defaultDecoyUrl ?? orgDefaultDecoyUrl ?? AB_DEFAULT_DECOY_URL`), incoming params never forwarded. Same status and header set as ALLOW (`Cache-Control: no-store`, `Location`, `Set-Cookie: __ab_id`).
- **BLOCK**: `botAction=tarpit` -> 200 text/html dripped 1 byte / 250 ms for <= 30 s (at most `AB_TARPIT_MAX` concurrently, overflow -> decoy); `botAction=block` -> neutral 403 (explicit opt-in only); `botAction=notfound` -> the byte-identical unknown-slug 404 (later-phase bot verdicts answer the link's own URL and set `ab:nf:{linkId}:{ipHash}`, TTL 600 s, checked only for notfound links).
- **CHALLENGE**: tiny neutral interstitial (strict CSP with nonce, no external resources) whose script POSTs `{t, q, w:{iw,ih,tz}}` to `/__ab/c/verify`. `pow`/`interactive` fall back to invisible in M1. Token = `b64url(json{v,rid,lid,iph,exp,n}).b64url(HMAC-SHA256)`, 60 s, bound to the ipHash, nonce single-use (`SET NX ab:chal:used:{nonce} EX 300`), link must be active (resolved via `ab:linkid:{id}`). Success sets `__ab_clr` (30 min, bound to ipHash) and returns the destination; any failure returns the decoy. The extra `q` field carries the original query string so params survive the interstitial.
- **No decision** (`action NONE`): unknown link, disabled, paused, expired, click cap reached. `fallbackUrl` is used when valid, else 404.
- Risk >= 90 with a bot action sets `ab:ip:flagged:{ipHash}` (7 d) asynchronously.
- The `__ab_id` device cookie (signed random ID, 1 year, HttpOnly, Secure, SameSite=Lax) is set on every link response.

## Events and metrics

One `contract.DecisionEvent` per hit (`ab.events.decision.v1`, stream `AB_EVENTS` created at startup, 24 h). `challenge_pass` / `challenge_fail` events come from the verify route. Metrics: `ab_edge_requests_total{action,outcome}`, `ab_edge_decision_seconds`, `ab_edge_collector_seconds{collector}`, `ab_edge_collector_errors_total{collector}`, `ab_signal_hits_total{layer,signal,phase}`, `ab_decisions_total{phase,action,mode}`, `ab_edge_phase_decision_seconds{phase}`, `ab_events_dropped_total`, `ab_tarpit_active`, `ab_edge_link_cache_{hits,misses}_total`, `ab_edge_challenge_verify_total{result}`.

## Wiring (T-014a)

- `wire.Build` constructs `ipintel.Load` (AB_DATA_DIR, async refresh; missing mmdb/feeds degrade to seed lists, logged once), `enrich.New`, `l1ip`, `l1proxy`, `l1tls` and `l2http` (profile DBs with `tls_profiles.json` / `h2fp_profiles.json` override in AB_DATA_DIR), `l1tcp` and the edge-local clearance collector. The engine is built with `engine.WithObserver(metrics)`, so `ab_edge_collector_seconds`, `ab_edge_collector_errors_total` and `ab_signal_hits_total` come from the engine.
- HTTPS uses `transport.NewServer` (ALPN h2 + http/1.1); `transport.ConnInfo` is the `server.ConnSource` (TLS, wire-order headers, `H2Info`, TCP). `syn.Capture` is the `SYNSource` only when `AB_TCP_FP_ENABLED=1` (Linux). The plain-HTTP listener has `rc.TLS == nil`.
- Before `Decide` the handler sets `rc.Attrs` `ja4`, `ja3`, `h2_fp`, `header_fp`, `tcp_os`. **`rc` is immutable after `Decide`** (late collectors may still read it); events are built from the Decision.
- Whitelist (CC-1): `ab:whitelist:cidrs:{orgId}` + `_global`; one org reloaded on `whitelist.changed{orgId}`, all (SCAN) when `ab:whitelist:version` changes; lookups are lock-free.

## Milestone 3 decision wiring (T-036a)

- `wire.Build` also registers `l6behavior`, `l7challenge` (inline), `l7keyhist` (keyhist Redis store), `l7botauth` (Redis directory cache + background fetcher, `AB_BOTAUTH_TRUSTED` comma list of agent hosts, `AB_BOTAUTH_FETCH=0` disables fetching), `l8nav` and `l8trap` (Redis). I/O collectors keep the engine collector timeouts; inline ones run inline. `Wired` also exposes `KeyObserver` (`keyhist.Adapter`) and `Nav` (`l8nav.Recorder`).
- `server.Run` passes them as `Options.KeyObserver` and `Options.NavRecorder`. After the request-phase decision of every link request the handler records navigation state asynchronously (`l8nav.Recorder.Record`, link id as key, 1 s timeout, dropped when the queue is full); unknown or invalid slugs call `Record` (path as key) plus `Record404`. Whitelisted decisions and verified agents (`CatVerifiedAgent`) are not recorded. The collector counts the current request itself, so recording after the decision does not double count.
- Tests: `go test ./edge/internal/wire ./edge/internal/server -run 'Build|Continuity|Enumeration|NavRecording'`; benchmarks `go test ./edge/internal/wire -run x -bench .` (stubbed collectors with the real registry, plus one against miniredis).

## Integration test

`go test -race -tags integration ./edge/internal/integration` runs real transport + engine + all collectors (fixture mmdb) + miniredis + embedded JetStream. ASN seed cross-check: `scripts/fetch-data.sh --no-city --no-feeds && go run ./decision/ipintel/cmd/asncheck`.

## Run locally

```bash
export AB_IP_HASH_KEY=dev-ip-hash-key AB_TOKEN_KEY=dev-token-key-0123456789 \
       AB_REDIS_URL=redis://localhost:6379/9 AB_DEFAULT_DECOY_URL=https://example.com/
go run ./edge/cmd/edge        # HTTP on :8088, metrics on :9100
redis-cli -n 9 SET ab:link:_default:demo '{"v":1,"id":"l1","orgId":"o1","host":"_default","slug":"demo","destinationUrl":"https://example.org/","status":"active","protection":{"mode":"balanced","challengeType":"invisible","botAction":"decoy"},"paramMode":"destination_wins"}'
curl -i localhost:8088/demo
```

## Tests

```bash
go test -race ./edge/...                       # miniredis + embedded NATS, no external services
go test -run TestHandlerLatencyReport -v ./edge/internal/server   # p50/p99 of the ALLOW path
go test -bench HandlerAllow -benchmem ./edge/internal/server
```

## Docker

```bash
docker build -f edge/Dockerfile -t antibot-edge .
```

Static binary on distroless/nonroot with a `HEALTHCHECK` (`/edge -healthcheck`). TCP SYN fingerprinting
(`AB_TCP_FP_ENABLED=1`) needs raw packet capture: run with `--cap-add=NET_RAW` (compose: `cap_add: [NET_RAW]`,
host networking on Linux; Docker Desktop NAT rewrites SYNs so it stays off locally).

## Sensor flow (Milestone 2, architecture 15)

- **Request phase**: after the phase-1 `Decide`, whitelist / verified-agent / bot actions / valid clearance v2 keep the M1 exits; otherwise `ResolveSensorMode` decides whether to serve the sensor page (snapshot `ab:sensor:t:{tid}` TTL 90 s, event `outcome=sensor`). Redis or bundle unavailable -> M1 flow with `Degraded: ["sensor"]`. `protection.overrides` map to `engine.Policy`.
- **Routes**: `GET /__ab/s/{buildId}.js` (strong ETag, `no-cache`, 304, records `ab:sensor:js:{deviceId}`), `GET /__ab/s/ping` (204), `POST /__ab/s/collect`, `GET /__ab/s/nojs?t=[&e=1]`. The page carries a `<noscript>` meta refresh in `<head>` and a link in `<body>`.
- **Sensor phase**: ticket verify, `GETDEL` snapshot, AES-GCM open, bounded decode, attrs (`sensor_status`, `subres_js`, `cookie_persisted`, `ip_changed`, `ja4_sensor`, `tcp_rtt_ms`, `device_hash`), `Decide(Phase=sensor)`. ALLOW/WHITELIST -> destination + clearance v2; any bot action or invalid input -> decoy (never 403/tarpit); CHALLENGE -> ALLOW. Events are `challenge_pass`/`challenge_fail` with the request-phase `request_id`.
- **DeviceObserver** (`server.Options.Observer`): `Observe(ctx, deviceHash, ipHash, verdict string) error`, verdict `human|bot|unknown`; no-op by default; called asynchronously only when a device hash exists. An observer that also implements the optional `RiskObserver` (`ObserveRisk(..., risk float64)`) receives the decision risk instead, so "bot with Risk >= 90 flags the device" works; `wire.Build` returns `devhist.Adapter` (both interfaces) and `server.Run` installs it. The device hash is `""` unless `canvas.h`, `webgl.renderer` and `fonts.h` are present (`signal.DeviceHash`).
- **Wiring**: `wire.Build` registers l1ip, l1proxy, l1tls, l1tcp, l2http, l2session, l3browser, l4device, l4history, l5consistency and the clearance collector (`wire_test.go` checks every Def against `contracts/signal-catalog.json`).
- **Snapshot read error** (transient Redis failure on `/__ab/s/collect`): not a decoy. The edge rebuilds from the ticket and the link, scores with an empty `Prior`, adds `sensor-snapshot` to `Degraded` and applies the 6.2 fail-safe; a missing or consumed snapshot stays `invalid`. The snapshot also carries the phase-1 `Features`, merged into the sensor-phase feature vector.
- **Image**: the sensor stage of `edge/Dockerfile` fails the build when the sensor build or its manifest is missing; only the bare binary without a bundle runs degraded. `AB_EDGE_SENSOR_DIR=/data/<dir>` (compose) serves an experimental bundle from `./data`.
- **STUN** (`internal/stun`): RFC 5389 Binding responder, per-source token bucket, fuzzed. **TCP RTT**: `transport.ConnInfo.TCPRTT()`.
- **Dev**: `GET /__ab/dev/as-ip?ip=&next=` (dev + `AB_DEV_TRUST_TEST_HEADERS=1` only), ring buffer entries gain `phase`, `deviceHash`, `sensorMs`.
- Tests: `go test -race ./edge/...`; `go test -bench 'Collect|SensorPage|HandlerAllow' ./edge/internal/server`; `go test ./edge/internal/stun -fuzz FuzzHandle`.

## Challenges (Milestone 3, architecture 16.1 / 16.3) - T-032

**Env**: `AB_POW_ALG` (`sha256` default | `argon2id`), `AB_POW_SHA_BITS` (`17-21`, risk-scaled leading zero bits), `AB_POW_ARGON_BITS` (`3-6`), `AB_INTERACTIVE_ENABLED` (`0`; the puzzle after PoW, never in permissive mode). Parsed in `internal/config` (`Config.PowParams()`).

**Ladder** (`server/ladder.go`, `contract.ResolveChallengeLadder`):
- Request-phase CHALLENGE with no sensor page (sensor off / bundle missing): `pow`/`interactive` -> PoW page (200, snapshot from the request phase); `invisible` -> M1 interstitial.
- Sensor-phase CHALLENGE: `pow`/`interactive` -> `{"u":"/__ab/c/p?t=<powTicket>"}` (event `decision`, action CHALLENGE, `outcome=pow`, phase sensor); `invisible`/`none` -> ALLOW (M2). No-JS / sensor-error visitors and a degraded snapshot cannot solve PoW and stay fail-open ALLOW.
- Challenge phase (`POST /__ab/c/verify`): `Decide(PhaseChallenge)` with `rc.Prior` = the stored prior signals, `rc.Behavior` = body `l6`, attrs `pow_status|pow_bits|pow_alg|pow_elapsed_ms|pow_client_ms`. ALLOW -> destination + clearance v2; bot action or any failed answer -> decoy + `challenge_fail`; still CHALLENGE -> puzzle (interactive + flag + not permissive) else ALLOW.
- Puzzle (`GET /__ab/c/z`, `z.png[&p=1]`, `POST /__ab/c/puzzle`): server PNG (noise background, gap at a seeded x/y; the piece is its own PNG), |x - offset| <= 4 px, honeypot field `hp` must be empty, attrs `puzzle_status|puzzle_ms`, `rc.Behavior` from the drag `l6`. The accessible link "Do another check instead" is a fresh PoW ticket; a still-ambiguous result of that extra round fails open (no second puzzle). The puzzle ticket is a PoW-format ticket with `alg = "puzzle"` and is only accepted by `/puzzle`.
- No challenge bundle in the manifest (`challenge` entry missing/unreadable): the sensor-phase step and the request-phase step fail open (ALLOW / M1 interstitial) with `Degraded: ["challenge"]`; `/__ab/c/p` answers a neutral 503 "temporarily unavailable" page (never a bypass).

**PoW state**: ticket `{cid,rid,lid,iph,exp,alg,bits,seed}` (`contract.SignPowTicket`); snapshot `ab:pow:{cid}` (120 s, `GETDEL` on verify; the page GETs only check the ticket). Replay / expiry / wrong nonce / wrong puzzle offset -> `pow_status|puzzle_status = failed`. Bad ticket signature, bad schema or an oversize body (> 16 KB) are unattributable: decoy without an event (counted in `ab_pow_result_total`). A Redis error on the snapshot degrades (`Degraded: ["pow-snapshot"]`, hash still checked, empty prior). `ab_pow_*` metrics below.

**Pages** (`internal/challenge`): neutral, unbranded, `noindex`/`no-store`, exact CSP (`contract.ChallengeCSP`), no external resources. Client contract for T-033: the JSON block `<script id="ab-boot" type="application/json">`:
- PoW: `{t, alg, bits, seed (b64url of the 16 raw seed bytes), from, v:"/__ab/c/verify", w:"/__ab/c/{buildId}.worker.js", wsri}`; script `/__ab/c/{buildId}.js` (SRI from the manifest `challenge` entry). Verify body `{"v":1,"t","n":<16 hex>,"ms","h","l6"}`.
- Puzzle: `{t, v:"/__ab/c/puzzle", img, piece, w, h, pw, py, max, alt, hp}` with input `#ab-slider`, the hidden honeypot input (its name is `boot.hp`; its value is posted as `hp`), status `#ab-status`; verify body `{"v":1,"t","x":<piece x>,"ms","hp":"<honeypot value>","l6":{...,"drag":{...}}}`.
- `/__ab/c/{buildId}.js` and `.worker.js` come from the manifest (ETag/304, `no-cache`); the worker response carries `ChallengeWorkerCSP`.

**Device key**: the sensor payload `key` is verified with `contract.KeyStatus(key, tid)`: attrs `key_status` (`ok|invalid|absent`) and `kid` (only when ok); the event field `kid`; both are stored in the challenge snapshot so the challenge phase and its event carry them. `rc.Behavior = payload.l6` in the sensor phase. The decoded payload limit is `contract.MaxSensorPayload3` (the envelope body limit of 32 KB still applies). `l6`/`key` shapes are bounded (`validBehavior`, `validKey`).

**KeyObserver** (`server.Options.KeyObserver`, default no-op): `Observe(ctx, kid, deviceHash, uaFamily, verdict string) error`, verdict `human|bot|unknown`, called asynchronously after every sensor- and challenge-phase decision that has a verified kid. `uaFamily` is the lower-cased `rc.Enrich.Device.Browser`. Integration (T-033/T-036) wires `decision/keyhist.Store.Observe` in `Run` (`Options{KeyObserver: wired.KeyObserver}`).

**Events**: challenge-phase events have `phase=challenge`, `challenge_pass|challenge_fail`, the same `request_id`, `pow_ms` (server issue -> verify) and `kid`; the dev decisions ring entries gain `kid`, `powMs` and the phase.

**Metrics**: `ab_pow_issued_total`, `ab_pow_verify_seconds`, `ab_pow_result_total{result}` (`ok`, `replay`, `expired`, `wrong_nonce`, `bad_snapshot`, `bad_ticket`, `bad_request`, `too_large`, `link_unavailable`), `ab_puzzle_issued_total`, `ab_puzzle_result_total{result}`, `ab_key_status_total{status}`.

**Tests**: `go test -race ./edge/internal/...` (E2E with the real engine + stub collectors, ladder tables, PoW/puzzle failure cases, device key, argon2id). `TestPowPageHeadlessCSPSmoke` drives headless Chromium (never a window) when `node_modules/playwright-core` is found (or `AB_PLAYWRIGHT_DIR`); it skips otherwise. `go test ./edge/internal/server -run P99 -v` checks the sha256 verify path (no Redis) is under 1 ms p99; `-bench 'PowVerifyCPU|Argon2'` gives ~10 us/op (sha256) and ~0.9 ms/op (argon2id, 1 MiB).

## Polymorphic sensor (T-033, architecture 16.3)
`internal/variant` loads `AB_SENSOR_DIR/variants/<id>.json` (`{id, seed, map, program, perm}`, server-only: only files named by the manifest are ever served) for every variant of a manifest-v2 bundle.
- **Page**: with variants in the manifest the sensor page picks a variant uniformly at random per page (`math/rand/v2`), puts `var` in the signed ticket and references
  `/__ab/s/{buildId}.{id}.js` with that variant's SRI. `GET /__ab/s/{buildId}.{id}.js` serves only ids listed in the manifest (canonical decimal form; ETag/304 like the plain script;
  the `subres_js` marker is set the same way). Variant files that cannot be read or validated disable the variants (warning, single bundle, M2 behaviour: fail-open); a manifest
  without `variants` (v1 or v2) is the M2 single bundle: no `var`, no `vm` required.
- **Collect**: for a ticket with `var`, the decrypted payload is mapped back to the canonical names (`Variant.Check`): an unknown field name, a missing `vm`, a `vm.var` different from the
  ticket's, or a `vm.tok` different from the VM program's output over SHA-256 of the canonical payload (without `vm`) and the ticket id means `sensor_status = invalid` (`l3.sensor.invalid`,
  VetoBot; metric `ab_sensor_collect_total{result="variant_unmapped|variant_no_token|variant_bad_token|variant_payload|variant"}`). A ticket whose variant the current bundle does not list
  (bundle rebuilt within the 60 s ticket life) is also invalid. Attr `variant` (decimal) is set on the sensor and challenge phases; the decision event carries `variant`.
- Go VM parity with the JS interpreter: `variant.TestVMParity` (1,200 programs x 3 inputs from `testdata/vm_vectors.json`, generated by `sensor/scripts/gen-vm-vectors.mjs`).
- Tests: `server/variants_test.go` (uniform pick, script/SRI, 404s for everything outside the manifest, valid / wrong var / bad token / missing token / foreign token / tampered / forged map / replay),
  `server/e2e_test.go` (headless Chromium, Firefox and WebKit against the real built bundle: sensor page -> variant -> collect -> PoW (worker and main-thread fallback) / puzzle (keyboard and drag) -> destination, plus replay of the captured collect and verify requests). Set `AB_E2E_SENSOR_DIR` to reuse a prebuilt dist.

## Deception, tracking and M3 wiring (T-036, architecture 16.1 step 2a, 16.3-16.6)

**New env** (`internal/config`): `AB_DECOY_GENERATED` (1) - `AB_MODEL_DIR` (`./models`, `/app/models` in the image, compose volume `models`, mounted read-only) - `AB_PAT_ISSUERS` (JSON list, parsed at startup; a bad list stops the edge) - `AB_ESCALATE_ON` (see below). `AB_BOTAUTH_*`, `AB_POW_*` are unchanged.

### Routes added (all reserved under `/__ab/`, none is ever a link slug)

| Route | Behaviour | Metrics |
|---|---|---|
| `GET /__ab/hp/<token>` | Honeypot hit. Always a plain `200` (identical body for a valid, forged or stale token, any method). A valid token records `event_type = honeypot` (same `request_id` as the page, `outcome = honeypot`, `is_human = false`) and flags `ab:hp:d:{deviceId}`, `ab:hp:k:{kid}` (kid via `ab:hp:dk:{deviceId}`, written when a verified key is seen) and `ab:hp:i:{ipHash}` (24 h). IP rule (arch. 9): never for mobile/private/CGNAT; datacenter/hosting at once; residential only after >= 2 distinct devices (`ab:hp:cand:{ipHash}`). Whitelisted addresses and verified agents (a request-phase `Decide` runs for the hit) are exempt. Token = the contract token with an extra `lid` in the signed JSON (`contract.VerifyHoneypotToken` accepts it). | `ab_honeypot_hits_total{result=hit,exempt,stale,invalid}`, `ab_trap_flags_written_total{kind=device,key,ip,ip_skipped}` |
| `GET /__ab/d/<seed>` | Generated decoy page (`internal/decoy`: catalogue / listing / search / article templates, deterministic per seed, `noindex,nofollow`, own CSP, no external resources, links only to further `/__ab/d/` pages). Seed = `core[~b64url(linkId)~mac]`; the MAC'd suffix attributes the hit to the link and is inherited by every maze link (a forged suffix is a page without event). Emits `outcome = decoy`, `action = DECEIVE` and sets `ab:decoy:d:{deviceId}` (-> `l8.decoy.followed`, VetoBot). Whitelisted addresses are not flagged. Bot actions redirect here when no link/domain/org decoy URL exists and `AB_DECOY_GENERATED=1` (resolution: link ?? domain ?? org ?? generated ?? `AB_DEFAULT_DECOY_URL`). | `ab_decoy_pages_total{template}` |
| `GET /__ab/b.js` | The landing beacon from the manifest `beacon` entry: CORS `*`, `Cache-Control: public, max-age=3600`, ETag/304, 404 without a beacon entry. **SRI for operators**: use the manifest `beacon.sri` (`sha384-...`) as `integrity` with `crossorigin="anonymous"`. | - |
| `POST /__ab/b/collect` | Beacon sink (`text/plain`, <= 8 KB). Always `204` (no oracle; `OPTIONS` answers a CORS preflight). Order: body limit -> shape -> cid HMAC -> per-ipHash rate limit (120/min) -> `ab:cid:{rid}` record -> `Origin` host must equal `destHost` (when the header is present) -> once per cid (`SET NX ab:cid:seen:{rid}`) -> `Decide(PhaseBeacon)` with `rc.Beacon`/`rc.Behavior` -> `event_type = behavior`, `phase = beacon`, same `request_id`. Post-hoc `keyhist`/`devhist` observe only on bot behaviour, or human when `l6.input.natural` fired. | `ab_beacon_total{result}`, `ab_beacon_risk` |
| `GET /__ab/px?cid=&v=&c=&id=` | Conversion pixel: `200` + 1x1 GIF always (`no-store`). A valid cid with a record publishes `ConversionEvent{source: pixel}` on `ab.events.conversion.v1` (`conversion_id` = `id` or the request id; `v` >= 0, `c` three letters, rate limit 300/min per ipHash). `events.Publisher.PublishConversion`. | `ab_pixel_total{result}` |
| `GET /__ab/s/pat?t=<ticket>` | Only with `AB_PAT_ISSUERS`: `401` + one `WWW-Authenticate: PrivateToken challenge=..., token-key=...` per issuer (challenge bound to the ticket id and the host); a retry with a valid `Authorization: PrivateToken token=...` sets `ab:pat:{tid}` (90 s) and answers a GIF; anything else answers a plain 200 (no loops). The next `collect` carries attr `pat=valid` (`l7.pat.valid`). The sensor page then includes the `<img>` and its CSP gains `img-src 'self'` (the contract CSP is unchanged without PAT). | `ab_pat_total{result}` |

Honeypot anchors are on the sensor page, the M1 interstitial, the PoW page and the puzzle page: `aria-hidden="true"`, `tabindex="-1"`, `rel="nofollow"`, hidden by `hidden` (display:none) and, on the challenge pages, by the nonce'd-`<style>` classes `.ab-h1` (display:none) and `.ab-h2` (off-screen 1x1, overflow hidden). Pages whose CSP has no `style-src` (sensor page, interstitial) use only the `hidden` attribute; no inline `style=` is ever emitted. The headless puzzle E2E checks computed style, bounding box, aria-hidden and that Tab never reaches an anchor.

### Click id, canary, escalation floor, model

- **Click id**: with `tracking.clickId` or `tracking.beacon`, every final ALLOW that redirects to the destination (request, sensor or challenge phase, including M1 verify) gets `<clickIdParam>=<cid>` (`contract.SignCID`, same vector as `api/src/lib/cid.ts`) and `ab:cid:{rid}` is written (7 d, synchronous with a 150 ms timeout). An existing query parameter of that name (in the destination or the incoming query) is **replaced**; other parameters are untouched. Decoys, fallbacks and geo-fence redirects never carry one (`ab_cid_issued_total{result}`).
- **Canary**: `canary: true` links set attr `canary=1` in the request phase; a decision carrying `l8.canary.hit` and a bot action writes the same flags as a honeypot hit (async; `ab_canary_hits_total`).
- **Escalation floor** (`AB_ESCALATE_ON`): unset = `l3.auto.cdp` for strict/balanced, `""` disables, a comma list overrides; permissive is always empty; unknown signal IDs stop the edge at startup (`config.ValidateEscalateOn` against the engine registry). Behaviour table (sensor phase, action would be ALLOW and a listed signal has points > 0):

| mode | challengeType | outcome |
|---|---|---|
| strict / balanced | `pow`, `interactive` | `{"u":"/__ab/c/p?t=..."}` (PoW), `Decision.EscalatedBy` = signal, reason `escalated by <id>` |
| strict / balanced | `invisible` (or empty) | engine CHALLENGE, edge fail-open ALLOW to the destination (`challenge_pass`) |
| strict / balanced | `none` | no escalation (engine ALLOW) |
| permissive | any | no escalation |
| any | veto allow / whitelist / BOT / DECEIVE | unchanged |

  `ab_escalated_total{signal}` counts escalations; the dev decision ring shows `escalatedBy`.
- **Models**: `registry.Registry` is `engine.Config.Model`; `Policy.ModelMode = registry.ModeFor(orgId)` per request; it loads `ab:model:active` at start, on `model.changed` (`ab:config:events`) and every 30 s. A bad model is refused and the old one stays. Events carry `model_version`, `model_log_odds`, `model_applied`. Metrics: `ab_model_load_errors_total`, `ab_model_loads_total`, `ab_model_active_info{version}`.
- `l8.nav.funnel_skip` (beacon phase) lives in `decision/signals/l8nav`.

### Tests
`go test -race ./edge/...` (deception: `deception_test.go`, `m3wire_test.go`, `fullflow_test.go`, `internal/decoy`; the headless engines also check honeypot invisibility). Benchmarks: `go test -run x -bench 'BeaconCollect|HandlerAllow' ./edge/internal/server`, `go test -run x -bench . ./edge/internal/wire`, `go test -run x -bench DecideSensorPhase ./decision/engine`.

## HTTP/3 and QUIC fingerprinting (T-050, architecture 17.1)

`AB_HTTP3_ENABLED` (default 1) serves HTTP/3 with `quic-go/http3` on UDP at `AB_EDGE_HTTPS_ADDR` (same address as HTTPS, same handler and decision path, same certificate). TCP HTTPS responses carry `Alt-Svc: h3=":<port>"; ma=86400`; the port is `AB_HTTP3_ALT_PORT` (compose sets it to `AB_HOST_PORT_EDGE_HTTPS`) or the HTTPS listen port. Compose publishes `${AB_HOST_PORT_EDGE_HTTPS}/udp`. `RequestContext.Transport` (`h1|h2|h3`, attr `transport`) feeds `ab_edge_requests_total{action,outcome,transport}`. Shutdown closes the HTTP/3 server before the TCP server.

| File | Purpose |
|---|---|
| `internal/quic/initial.go` | RFC 9001 5.2 Initial secrets (v1 and v2), header protection, AES-128-GCM, CRYPTO frames; allocation-light, never modifies the datagram |
| `internal/quic/capture.go` | `Store`: LRU by DCID (4096 connections, TTL 30 s), reassembly of the ClientHello over at most 3 packets / 4 KB, address index used by `ConnContext` |
| `internal/quic/tparams.go` | `ja4q` (`tlsfp.JA4` with transport `q`) and `qtp` |
| `internal/quic/conn.go` | `PacketConn` wrapper; observes each datagram in `ReadFrom`, never delays or drops it |
| `internal/server/http3.go` | `StartHTTP3`, the per-connection `ConnSource`, Alt-Svc middleware |

`qtp = <12 hex of sha256 over the sorted non-GREASE transport-parameter IDs>_<max_idle_timeout>_<max_udp_payload_size>_<initial_max_data>_<initial_max_stream_data_bidi_local>_<initial_max_streams_bidi>_<active_connection_id_limit>_<g|n>` (`-` = parameter absent, `g` = a GREASE parameter was sent). The IDs are sorted, not in wire order as the architecture text says, because Chromium randomises the order per connection (measured: the ordered hash changed on every launch).

Trade-offs and limits:
- The wrapper implements `net.PacketConn` (+ `SyscallConn`, buffer setters) but not `ReadMsgUDP`, so quic-go reads through `ReadFrom` and does not use batched reads, ECN or GSO on this socket. DF and buffer sizing still apply.
- HTTP/3 request headers reach the handler as a map: `rc.Headers` is sorted by name, `rc.H2` is nil and `l2.headers.order_mismatch` is skipped for `h3`. `rc.TLS` carries SNI/ALPN/version but no `RawClientHello`, so the TCP/TLS `l1.tls.*` and `l5` profiles stay silent on h3; `l1quic` judges the QUIC hello.
- Capture is keyed by DCID and found again by the client's address when the connection is accepted. A client that never completes the capture (more than 3 packets, > 4 KB, undecryptable) has empty `ja4q`/`qtp` and `l1quic` is silent.
- Retry and Version Negotiation are not inspected; QUIC versions other than v1 and v2 are ignored.

### Capturing QUIC profiles (`decision/signals/l1quic/profiles.json`)
Everything runs on loopback and in headless browsers only.
1. `go build -o qcapture ./edge/internal/quic/cmd/qcapture` (a throw-away self-signed HTTP/3 + HTTPS endpoint that prints one `HIT`/`CAPTURE` JSON line per client).
2. Browsers: `AB_PLAYWRIGHT_DIR=<dir containing node_modules/playwright> node edge/internal/quic/cmd/qcapture/capture-browsers.mjs ./qcapture chromium msedge firefox`. It launches `headless: true` browsers (Chromium with `--origin-to-force-quic-on` plus an SPKI pin; Firefox with the HTTP/3 prefs and `network.http.http3.alt-svc-mapping-for-testing`) and prints their `ja4q`/`qtp`. Firefox rejects the self-signed certificate and falls back to HTTP/2, but its Initial is still captured (`initials`).
3. Libraries: `go run ./edge/internal/quic/cmd/qlib https://localhost:<port>/` (quic-go); `python -m venv .venv && .venv/Scripts/python -m pip install aioquic && .venv/Scripts/python edge/internal/quic/cmd/qcapture/aioquic_client.py 127.0.0.1 <port> localhost` (aioquic).
4. Run each client at least three times, add an entry with `ja4q` (sections b_c are compared), `qtp` (12-hex hash or full string), `version` and a `source` note (client, version, date, procedure), then `go test ./decision/signals/l1quic`.

Profiles not captured (not available on this machine): Safari/WebKit (no macOS; the signal stays silent for Safari UAs), Chrome/Firefox on Android and iOS, curl with HTTP/3 (the local curl has no HTTP/3), quiche, ngtcp2, msquic. An ops override can be dropped as `AB_DATA_DIR/quic-profiles.json` (same schema, replaces the embedded set).

Tests: `go test -race ./edge/internal/quic ./edge/internal/server -run 'HTTP3|AltPort|TransportOf'` (RFC 9001 A.1/A.2 and RFC 9369 A.2 vectors in `internal/quic/testdata`, fuzz targets `FuzzParseInitial`, `FuzzParseFrames`, `FuzzQTP`, end-to-end h3 + TCP test). Benchmarks: `go test -run x -bench . ./edge/internal/quic`.

## Token key rotation and shared-address flags (T-055)
- `AB_TOKEN_KEY_PREV` (optional, at least 16 bytes): during a rotation window the edge verifies tickets, cookies (`__ab_id`, `__ab_clr`), click ids, honeypot tokens and decoy references signed with either key and signs only with `AB_TOKEN_KEY` (`internal/server/keyring.go`, `TestTokenKeyRotationWindow`). Procedure: `docs/runbook.md` section 5.
- IP flags for shared addresses (residential, business, unknown ASN class) list the bot device ids they were raised for (`devs`); `l1.ip.flagged` applies only to those devices, so the next human behind the same CGNAT or residential address is not penalised for 24 h. Datacenter flags and legacy flags without `devs` still apply to every visitor.

## Cross-site pooling (T-052)

`internal/pool`: `Modes` (org mode from `ab:orgcfg:pool:{orgId}`, default `consume`, 15 s cache), `Reporter` (async: observations -> org mode check -> `decision/pool.Build` -> 10 min dedupe -> per-org cap -> JetStream `AB_POOL`, subject `ab.pool.v1`, 7 d) and `Consumer` (durable queue group `pool-agg`, writes `ab:pool:{kind}:{poolId}`). Wiring: `server/poolrun.go` (one call in `run.go`), `server/poolhook.go` (called from `finishEv`, never blocks), `wire.Deps.Pool` (adds `l8pool` when `AB_POOL_KEY` is set). Env: `AB_POOL_KEY`, `AB_POOL_MIN_ORGS` (3), `AB_POOL_MAX_PER_ORG_MIN` (600). Only orgs with `pooling=contribute` publish; the wire carries only keyed pool ids and an org tag, never a raw IP, ipHash, deviceHash or kid. E2E: `go test -race ./edge/internal/pool`.

## Tracing (T-053)

`internal/telemetry`: OpenTelemetry spans (`edge.request` > `decision` > `collector.<name>` for I/O collectors, `sensor.collect`, `challenge.verify`, `beacon.collect`), off unless `OTEL_EXPORTER_OTLP_ENDPOINT` is set; sampler via `OTEL_TRACES_SAMPLER[_ARG]` (default parentbased ratio 0.01). Sampled decisions stamp a `traceparent` header on the NATS event. Details and the observability compose profile: `docs/observability.md`. Test: `go test ./edge/internal/telemetry`.

## External CAPTCHA and the interactive step (T-061, architecture 18.2 / 18.3)
- `challengeType: captcha` sends a CHALLENGE (request phase with the sensor off, or sensor phase) straight to the org's provider page `GET /__ab/c/k?t=<ticket>`; the widget's token is verified by `POST /__ab/c/captcha` (`{"v":1,"t","token","l6"}` -> `{"u"}`). Providers: Turnstile, hCaptcha, reCAPTCHA v2/v3, configured per organisation in the dashboard (`PATCH /org`); the secret is read from `ab:orgcfg:captcha:{orgId}` (AES-256-GCM, key derived from `AB_CAPTCHA_KEY`, cached 15 s). No provider: behaves as `pow` (`ab_captcha_fallback_total{reason="no_provider"}`); permissive: as `invisible`.
- Server-side verification (`edge/internal/captcha`): 3 s timeout, no `remoteip`, `success`, hostname = request host, `challenge_ts` within 300 s, v3 score >= `minScore` and action `ab_challenge`. A provider outage (timeout, network, 5xx, bad secret) is `captcha_status=error`: no signal, fail open to the destination. In `AB_ENV=dev` an empty hostname or the providers' published test-key hostnames (`example.com`, `dummy-key-pass`, `testkey.google.com`) are tolerated.
- The page runs under a CSP that adds only the chosen provider's origins and carries an accessible link to an extra PoW round.
- 18.3: after a solved PoW whose result would be ALLOW, if the sensor phase escalated (`Decision.EscalatedBy`) or `l3.auto.cdp` fired, strict/balanced links (any `challengeType` that reached PoW) get the interactive step: the provider page when the org has one and `useForInteractive`, else the built-in puzzle (independent of `AB_INTERACTIVE_ENABLED`). `AB_ESCALATE_INTERACTIVE=0` disables it. Events carry `captcha_provider`, `captcha_status`, `interactive_reason`; metrics `ab_captcha_verify_total`, `ab_captcha_verify_seconds`, `ab_captcha_fallback_total`.
- Env: `AB_CAPTCHA_KEY`, `AB_ESCALATE_INTERACTIVE`, dev-only `AB_CAPTCHA_VERIFY_URL_{TURNSTILE|HCAPTCHA|RECAPTCHA}` (fake siteverify in tests). Tests: `go test ./edge/internal/captcha ./edge/internal/server -run 'Captcha|InteractiveStep'`.
