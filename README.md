# ANTIBOT

ANTIBOT is a bot-protection and redirect-link platform. Marketers create short links that point at a destination (an affiliate offer, a landing page). Every click is scored in a few milliseconds by a layered decision engine (IP/ASN intelligence, TLS and HTTP fingerprints, optional TCP fingerprints, behavioural tokens, device history) and routed accordingly: real humans reach the destination, bots get a decoy, a tarpit, a 403 or a plain 404 page (as if the link did not exist), and borderline traffic gets an invisible challenge. Verified crawlers and link-preview bots (Googlebot, Slackbot, ...) reach the real destination by default; the opt-in cloaking mode (`AB_CLOAK_VERIFIED_AGENTS`, below) instead answers them with a fixed HTML page or the same 404 an unknown link gets, while humans and other bots are unaffected.

Around the edge there is a control plane: an API (links, domains, whitelist, abuse reports, analytics), an ingest worker that stores every decision in ClickHouse, and a dashboard with live feed and a "Why?" view that explains each decision signal by signal.

## Architecture

```mermaid
flowchart LR
  V[visitor] -->|TLS / HTTP| E[edge - Go + decision engine]
  E -->|link config, whitelist| R[(Redis)]
  E -->|decision events| N[(NATS JetStream)]
  N --> I[ingest worker - TS]
  I --> C[(ClickHouse)]
  A[api - Fastify] --> P[(Postgres)]
  A -->|publishes config| R
  A --> C
  A -->|SSE live feed| N
  D[dashboard - Next.js] -->|REST + SSE| A
```

Details and all contracts: [`docs/architecture.md`](docs/architecture.md).

### Milestone 2: browser sensor, two-phase decisions, API platform

- **JavaScript sensor (L3, L4, L5)**: about 25 probes run in the visitor's browser: automation and headless signals, canvas, WebGL, audio, font and hardware fingerprints, and time zone, language and user-agent consistency. The result is AES-256-GCM encrypted into a single-use payload, collection is capped at 350 ms, and visitors with JavaScript disabled take a fallback path. Every probe and the privacy disclosure are listed in [`sensor/PROBES.md`](sensor/PROBES.md).
- **Two-phase decisions**: the request phase (L1, L2) can hand a borderline visitor to the sensor phase, where the edge scores again with the sensor signals. A clearance cookie (v2) lets a visitor who passed skip the sensor on the next click. Device history and an optional WebRTC address check through the edge's own STUN responder (UDP 3478 by default) support the decision.
- **API keys**: scoped keys (`links:read`, `links:write`, `analytics:read`, `whitelist:write`) sent as `Authorization: Bearer <key>`, created by owners and admins. Managing keys needs a browser session.
- **Two-step login**: TOTP (authenticator app) with ten single-use recovery codes, switched on in the Security page.
- **Members, invites and platform admin**: invite links (no e-mail is sent) with the owner, admin, member and viewer roles enforced on every request. Accounts listed in `AB_PLATFORM_ADMIN_EMAILS` are platform admins who triage abuse reports across organisations.
- **Dashboard pages**: Signals, the two-phase "Why?" view, API keys, Security (TOTP), Members, CSV/JSON export buttons and decision labels.

### Milestone 3: behaviour, challenges, deception, ML

- **Behaviour (L6)**: aggregated mouse, pointer, keyboard, scroll and touch statistics from the sensor page, the challenge pages and an opt-in landing-page beacon. Raw coordinates and key values are never sent. Absence of input is never suspicious on its own.
- **Proof-of-work and puzzle challenges**: a `pow` challenge (SHA-256 by default, Argon2id optional) per link, with difficulty scaled by risk. The optional interactive puzzle is off until `AB_INTERACTIVE_ENABLED=1`. Solving a proof of work is a cost gate, not evidence of a human.
- **Polymorphic sensor and device key**: each sensor build ships many variants with renamed fields and a small bytecode program per variant. A non-extractable ECDSA device key (per browser profile) gives device continuity that low-entropy fingerprints cannot.
- **Deception**: hidden honeypot links, canary links (flagged on the link), and generated decoy pages (`AB_DECOY_GENERATED=1`) that bots follow into a maze of further decoys.
- **Click id, beacon, pixel and conversions**: optional click ids on destination URLs, a landing-page beacon, a 1x1 conversion pixel and a server postback. Conversions are joined to the final verdict, so bot conversions can raise an alert.
- **ML scoring**: an XGBoost model trained on the exported dataset (`ml/`), with a pure-Go evaluator in the edge. It runs in `shadow` mode first (computed and logged, not applied) and can then be set to `active`, per organisation if needed.
- **Credential abuse**: login-risk scoring for operator logins through `POST /v1/risk/login`, password-spray detection and breached-password checks on the platform itself.
- **Alerts**: rules (bot-rate and traffic spikes, honeypot and canary hits, challenge failures, credential stuffing, bot conversions and more) evaluated every 60 seconds, delivered to signed webhooks or Telegram.

### Milestone 4: transport, TLS, pooling, observability, deployment

- **HTTP/3 and QUIC fingerprinting**: the edge also serves HTTP/3 over UDP on the HTTPS port. It records QUIC client fingerprints (`ja4q`, `qtp`) and flags mismatches with the claimed browser and known QUIC libraries.
- **ACME on-demand TLS**: certificates for verified custom domains are issued and renewed by the edge (CertMagic), with challenge state shared through Redis. Off by default.
- **Cross-site pooling**: organisations can opt in to share anonymised, HMAC-keyed reports about bad IPs, devices and keys. The default `consume` uses the pool and shares nothing.
- **Observability**: OpenTelemetry tracing (off until an OTLP endpoint is set), Prometheus metrics for the edge, API and ingest, and an opt-in Grafana stack.
- **Deployment and CI**: a Helm chart (`infra/helm/antibot`), a Terraform module for an existing cluster (`infra/terraform`), and GitHub Actions workflows for checks and tagged releases. See [Deployment](#deployment).

### Milestone 5: external CAPTCHA, interactive step, 404 for bots

- **External CAPTCHA providers**: each organisation can opt in to Cloudflare Turnstile, hCaptcha or Google reCAPTCHA (v2 checkbox or v3 score). Provider secrets are stored encrypted with `AB_CAPTCHA_KEY`. Off by default; the visitor's IP address and browser data go to the provider, so mention it in your privacy notice.
- **Show bots a 404 page**: a bot action that answers exactly like an unknown link, including bots recognised only after the sensor, proof of work or puzzle.
- **Opt-in cloaking of verified agents**: `AB_CLOAK_VERIFIED_AGENTS=1` answers verified crawlers and link-preview bots (Googlebot, Slackbot, Google Safe Browsing, ...) with a fixed page instead of the destination, while humans and unverified bots are unaffected. `AB_CLOAK_HTML` (inline) or `AB_CLOAK_HTML_FILE` (a path) serve that HTML at status 200; leave both empty to answer the same byte-identical 404 an unknown link gets. Off by default.
- **Interactive step after proof of work**: on strict and balanced links, a visitor whose browser shows automation evidence gets one more step (the provider's check or the built-in puzzle) before the destination. `AB_ESCALATE_INTERACTIVE=0` turns it off.
- **HSTS option**: `AB_EDGE_HSTS` sets `Strict-Transport-Security` on HTTPS and HTTP/3 responses (on by default in production, off in development).

The settings and the screens are in the [user guide](docs/guide/index.html) (sections 6 and 15) and the procedures in [`docs/deploy.md`](docs/deploy.md) and [`docs/runbook.md`](docs/runbook.md).

## Prerequisites

| Tool | Version | Notes |
|---|---|---|
| Docker Engine / Docker Desktop with Compose v2 | Compose v2 (`docker compose`) | about 8 GB RAM for the Docker VM, about 15 GB free disk |
| bash | 4+ (Git Bash from Git for Windows on Windows; macOS system bash 3.2 works, `brew install bash` is safer) | |
| Git | any recent | to clone the repository |
| openssl, curl | any recent (OpenSSL 1.1+/3 or LibreSSL) | dev certificates, data download (both ship with Git Bash) |
| Node.js + npm | Node 22+, npm 10+ | **optional**, only for development and `npm test` (the seed runs inside the api container) |
| Go | 1.26 | **optional**, only to run the Go tests |

Network access is needed on first run (Docker images, npm packages inside the image build, free IP datasets).

## Quick start

```bash
git clone <repository-url> antibot && cd antibot
bash scripts/bootstrap.sh --with-demo-traffic   # or without the flag for an empty dashboard
```

`bootstrap.sh` (no Node needed on the host) checks the prerequisites and that the host ports are free, creates `.env` (fresh random dev keys), generates the dev CA and certificates, downloads the IP datasets, builds and starts the stack (`docker compose up -d --build`), waits until every service is healthy, seeds the demo organisation and prints the URLs. It is idempotent: an existing `.env` is never overwritten. The demo login is `demo@antibot.local`; the password is the `AB_SEED_PASSWORD` value in `.env` (also printed at the end of the run).

Manual alternative: `cp .env.example .env`, edit the keys, `bash scripts/dev-certs.sh && bash scripts/fetch-data.sh && docker compose up -d --build`, then `docker compose exec -T api docker-entrypoint.sh seed`.

**Dev mode.** The defaults run the stack in development mode (`AB_ENV=dev`, `AB_DEV_TRUST_TEST_HEADERS=1`, `AB_DEV_DEBUG=1`, all in `.env`): any client can spoof its IP with the `X-AB-Test-Client-IP` header, which bypasses the whitelist. Use it locally only. For an internet-facing deployment set `AB_ENV=prod`, `AB_DEV_TRUST_TEST_HEADERS=0`, `AB_DEV_DEBUG=0` and replace all keys and passwords (see the warning at the top of `.env.example`).

### Optional: observability stack

```bash
docker compose --profile observability up -d     # adds otel-collector, tempo, prometheus, grafana
```

Grafana is on `http://127.0.0.1:3001` and Prometheus on `http://127.0.0.1:9090` (see [Ports](#ports)). Metrics are scraped without any setting. To send traces, add these to `.env` and recreate the `edge`, `api` and `ingest` containers (`docker compose up -d`):

```bash
OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4318
OTEL_TRACES_SAMPLER_ARG=1.0      # dev only; the default sample ratio is 0.01
```

The Grafana admin password is `AB_GRAFANA_ADMIN_PASSWORD` (default `admin`, development only: change it before exposing the port). Tracing is fully off when `OTEL_EXPORTER_OTLP_ENDPOINT` is empty.

### Optional: HTTP/3 and automatic certificates (ACME)

- **HTTP/3** is on by default (`AB_HTTP3_ENABLED=1`). The edge answers on UDP at the HTTPS port, so publish that UDP port in your firewall as well. `AB_HTTP3_ALT_PORT` sets the port advertised in `Alt-Svc` (default: the HTTPS listen port; compose sets it to `AB_HOST_PORT_EDGE_HTTPS`).
- **ACME** is off in dev (`AB_ACME_ENABLED=0`). To try it, use Let's Encrypt staging first and set, in `.env`:

  ```bash
  AB_ACME_ENABLED=1
  AB_ACME_AGREE=1                  # required
  AB_ACME_EMAIL=<your contact address>   # operator contact
  AB_ACME_CA=https://acme-staging-v02.api.letsencrypt.org/directory
  AB_ACME_STORAGE_KEY=<64 hex characters, from: openssl rand -hex 32>
  AB_ACME_RATE_PER_MIN=10
  ```

  Certificates are only issued for custom domains that are verified in the dashboard, and the public ports 80 and 443 must reach the edge's HTTP and HTTPS ports. Leave `AB_ACME_CA` empty for the production CA only after the staging run works.

### Changing ports, binding, project name

Set the variables in the shell **before the first `bootstrap.sh` run** (they are copied into the new `.env`, and the host-side URLs are derived from them), or edit the `AB_HOST_PORT_*` lines in `.env` afterwards and run `docker compose up -d` (also update `AB_PUBLIC_BASE_URL`, `AB_API_URL`, `AB_ALLOWED_ORIGINS` and the `AB_*_URL` host URLs). Example, a second isolated copy:

```bash
COMPOSE_PROJECT_NAME=second AB_HOST_PORT_EDGE_HTTPS=18443 AB_HOST_PORT_API=14000 AB_HOST_PORT_DASHBOARD=13000 bash scripts/bootstrap.sh
```

## Ports

| Variable | Default | Service |
|---|---|---|
| `AB_HOST_PORT_EDGE_HTTPS` | 8443 | edge HTTPS (short links), and the same number over UDP for HTTP/3 (QUIC) |
| `AB_HOST_PORT_EDGE_HTTP` | 8088 | edge HTTP (`/healthz`, links over plain HTTP in dev) |
| `AB_HOST_PORT_EDGE_METRICS` | 9100 | edge Prometheus metrics |
| `AB_HOST_PORT_EDGE_STUN` | 3478 (UDP) | edge STUN responder for WebRTC address probing (`AB_EDGE_STUN_ADDR`; empty turns it off) |
| `AB_HOST_PORT_API` | 4000 | API (`/v1`, `/docs`) |
| `AB_HOST_PORT_DASHBOARD` | 3000 | dashboard |
| `AB_HOST_PORT_POSTGRES` / `_REDIS` / `_NATS` / `_NATS_MONITOR` | 5432 / 6379 / 4222 / 8222 | postgres / redis / nats |
| `AB_HOST_PORT_CLICKHOUSE_HTTP` / `_CLICKHOUSE_NATIVE` | 8123 / 9000 | clickhouse |
| `AB_HOST_PORT_GRAFANA` | 3001 | Grafana (observability profile only) |
| `AB_HOST_PORT_PROMETHEUS` | 9090 | Prometheus (observability profile only) |
| `AB_HOST_PORT_OTLP_HTTP` / `_OTLP_GRPC` | 4318 / 4317 | OpenTelemetry collector, OTLP (observability profile only) |

Only the edge ports 8443/8088 listen on all interfaces (`AB_PUBLIC_BIND=0.0.0.0`, needed for visitors and LAN devices). Everything else (API, dashboard, metrics, databases, observability) is bound to `127.0.0.1` (`AB_PRIVATE_BIND`). `COMPOSE_PROJECT_NAME` (default `antibot`) names the containers, volumes and images.

## Demo walkthrough

1. Open http://localhost:3000, sign in, and create a link (Links > New) with mode `balanced`, a destination URL and a slug, e.g. `shop`.
2. Trust the dev CA (see below), then open `https://localhost:8443/shop` in a real browser. You land on the destination.
3. `curl -i --cacert data/certs/ca.pem https://localhost:8443/shop` - curl has no browser fingerprint and is sent to the decoy.
4. Back on the dashboard Overview watch the live feed; open the link, then the decision log, and click "Why?" to see every signal and its points.

## Tests

```bash
scripts/check.sh          # gofmt, go vet, go test, npm lint/typecheck/test, openapi lint
npm test -w dashboard     # single workspace
```

### Verification (window-free)

`scripts/check.sh`, `npm test` and `npm test -w sensor` never open a visible browser window: the sensor browser suite runs
headless Chromium, Firefox and WebKit only. The headed (visible) sensor suite is opt-in:

```bash
npm run test:browser:headed -w sensor   # opens real browser windows
AB_CHECK_BROWSER=1 scripts/check.sh     # check.sh plus the headed suite
```

The synthetic bot/human harness lives in [`testing/harness`](testing/harness/README.md) (`npm run matrix -w @antibot/harness`).

## Repo map

| Path | Purpose |
|---|---|
| `contracts/` | OpenAPI, JSON schemas, ClickHouse DDL, Redis contract, test vectors, `@antibot/contracts` |
| `internal/contract/` | Go structs + Redis key / NATS subject helpers |
| `decision/` | signals, collectors, scorer, engine, IP intelligence |
| `edge/` | Go edge server (transport, handler, config cache, events) |
| `api/` | Fastify API + ingest worker (one Docker image, two commands) |
| `dashboard/` | Next.js dashboard |
| `testing/harness/` | bot/human synthetic harness |
| `sensor/` | JavaScript browser sensor, challenge client, behaviour module, landing beacon |
| `ml/` | Python dataset export and model training (XGBoost, ONNX export, evaluation) |
| `infra/helm/` | Helm chart `antibot` for Kubernetes |
| `infra/terraform/` | Terraform module that installs the Helm chart on an existing cluster |
| `infra/grafana/` | Grafana dashboards and provisioning (observability profile) |
| `.github/workflows/` | CI (`ci.yml`) and tagged releases (`release.yml`) |
| `testing/acme/` | Pebble end-to-end test for on-demand TLS |
| `scripts/` | `bootstrap.sh`, `check.sh`, `dev-certs.sh`, `fetch-data.sh`, `dev-infra.sh`, `export-release.sh` |
| `docs/` | architecture, plan, task briefs, [`deploy.md`](docs/deploy.md), [`runbook.md`](docs/runbook.md), [`runbook-dev.md`](docs/runbook-dev.md), `security/`, `privacy/`, `reports/` |
| `docs/security/` | OWASP ASVS checklist, threat model, licence inventory |
| `docs/privacy/` | privacy-notice template for operators, DPIA notes |

## Results and reports

- [Milestone 1 report](docs/reports/m1-report.md)
- [Milestone 2 report](docs/reports/m2-report.md)
- [Milestone 3 report](docs/reports/m3-report.md)
- [Milestone 4 report](docs/reports/m4-report.md)

Headline M3/M4 results (from the reports; most are headless or client-driven):

- Live M2 to M4 upgrade: `decision_events` 475,463 before and after, and the compared rollups, Postgres counts and overview totals are identical.
- Decision latency (Go benchmarks): request phase 26.6 us (target below 50 us), sensor phase 20.2 us (target below 80 us).
- k6 on the live edge: request phase 2,348 req/s and sensor phase 1,152 req/s, both with 0 % errors (single host, Docker NAT).
- Window-free detection on the M3 profiles: 63.5 % overall (115/181). Weak spot: `behavior_synthetic` (scripted mouse) 28.2 % (24/85); `beacon_forgery` 0 % (0/5).
- PoW solve time in headless Chromium (n=45): p50 270 ms, p95 774 ms.
- Not measured: there were no headed (visible-browser) runs for M3/M4, so there is no M3/M4 human false-positive rate (the last human measurement is M2: 0 false positives in 272 runs). The ML model was trained but not deployed, CI has not run on GitHub, and the Helm chart has not been installed on a cluster.

## Privacy and fingerprinting

ANTIBOT collects TLS/HTTP/QUIC fingerprints, a hashed IP (HMAC, raw IPs are never logged or stored in events), a signed device cookie (`__ab_id`) and, with the sensor, browser signals. Milestone 3 and 4 add aggregated behaviour statistics, a pseudonymous device key (`kid`), the landing-page beacon and click id, conversion events, and login-risk events for operator logins. Pooling, when an organisation opts in to `contribute`, shares HMAC-keyed IP, device and key reports across organisations.

Operators deploying it must disclose this fingerprinting and these identifiers in their own privacy policy and obtain consent where the law requires it. Start from the operator template in [`docs/privacy/privacy-notice-template.md`](docs/privacy/privacy-notice-template.md) and read the data-protection impact assessment inputs in [`docs/privacy/dpia-notes.md`](docs/privacy/dpia-notes.md). Data deletion: use the API data-deletion endpoint to remove a visitor's/org's stored records (see `contracts/openapi.yaml`).

## Deployment

Three targets, from small to large: Docker Compose on one host (this repository's `docker-compose.yml`), Kubernetes with the Helm chart in `infra/helm/antibot`, and Terraform on an existing cluster (`infra/terraform`). Production settings, the upgrade procedure and key rotation are in [`docs/deploy.md`](docs/deploy.md). Operational procedures are in [`docs/runbook.md`](docs/runbook.md); the development runbook is [`docs/runbook-dev.md`](docs/runbook-dev.md).

## Security

The security checklist (OWASP ASVS 4.0, level 2 based), with status and evidence per item, is in [`docs/security/checklist.md`](docs/security/checklist.md). The STRIDE threat model per component is in [`docs/security/threat-model.md`](docs/security/threat-model.md), and the licence inventory is in [`docs/security/licences.md`](docs/security/licences.md). The development defaults are not secure settings: see the warning at the top of `.env.example` and the production differences in [`docs/deploy.md`](docs/deploy.md).

## Licence

Released under the MIT License - see [LICENSE](LICENSE). Third-party components and datasets are under their own licences - see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) (DB-IP Lite data: CC-BY-4.0, attribution required).

## Attribution

IP geolocation/ASN data: DB-IP Lite, licensed under CC-BY-4.0 - "IP Geolocation by DB-IP" (https://db-ip.com).

## Troubleshooting

- **`curl` on Windows fails with schannel revocation errors / closes the connection**: add `--ssl-no-revoke` (the dev CA has no revocation endpoint).
- **Browser warns about the certificate (Windows)**: `certutil -user -addstore Root data\certs\ca.pem`, restart the browser. Remove with `certutil -user -delstore Root "ANTIBOT Dev Local CA"`. macOS/Linux commands are printed by `bootstrap.sh`. Firefox has its own store (import `ca.pem`).
- **A host port is in use**: `bootstrap.sh` names the variable to change (e.g. `AB_HOST_PORT_API`); set it in `.env` and re-run. Check a port with `netstat -ano | findstr :4000` (Windows) or `lsof -i :4000` (macOS/Linux). On Windows, Hyper-V can reserve port ranges (`netsh int ipv4 show excludedportrange protocol=tcp`); pick a port outside them.
- **Two copies on one machine**: give each its own `COMPOSE_PROJECT_NAME` and ports (see above).
- **TCP fingerprinting is off locally**: Docker Desktop NAT rewrites SYN packets, so `AB_TCP_FP_ENABLED=0`. It only works on a Linux host with `NET_RAW` and host networking.
- **npm 11 install-script approval prompts**: approve the prompts, or run `npm install --ignore-scripts` and then `npm run build -w @antibot/contracts`.
- **Dashboard shows API errors after changing the API URL**: Next bakes `AB_API_URL` at build time; rebuild with `docker compose up -d --build dashboard`.
- **Scripts fail with `: command not found`**: a checkout with CRLF line endings; the repository pins LF via `.gitattributes`, so re-clone (or `git add --renormalize . && git checkout -- .`).
- **Edge cannot read the certificate on Linux**: `data/certs/edge-key.pem` is mode 600; the container runs as nonroot, so `chmod 644` it for local dev.
- **After a Docker Desktop restart, some services stay stopped**: older installs may leave the postgres, redis, nats and clickhouse containers stopped. Run `docker ps -a` to find them and `docker start` on each, or re-run `scripts/bootstrap.sh`. Current installs set `restart: unless-stopped` on these services, so they come back with Docker.
- **`docker info` hangs and containers cannot be stopped (Windows)**: WSL is wedged. Quit Docker Desktop, run `wsl --shutdown --force` in PowerShell, then start Docker Desktop again.
