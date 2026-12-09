# Deployment

Three ways to run ANTIBOT, from small to large:

| Target | Use it for | Section |
| --- | --- | --- |
| Docker Compose on one host | a single VM, a staging box, a first production pilot | [Compose](#1-docker-compose-single-host) |
| Kubernetes with the Helm chart | production, horizontal scale of the edge | [Helm](#2-kubernetes-with-helm) |
| Terraform on an existing cluster | the same chart, installed and its Secrets created from Terraform | [Terraform](#3-terraform-on-an-existing-cluster) |

Repository placeholder: `YOUR-ORG/antibot` (images `ghcr.io/YOUR-ORG/antibot/{edge,api,dashboard}`). Nothing is published until the release is approved. Replace the placeholder with your organisation when you export the repository (`scripts/export-release.sh`).

All services read their configuration from environment variables named exactly as in `.env.example`. The chart, Compose and Terraform differ only in how they set them.

## 1. Docker Compose, single host

`docker-compose.yml` is the development stack (dev switches on, dev passwords, ports bound for local use). For a single production host:

1. Copy `.env.example` to `.env` and **replace every key, secret and password**. Set `AB_ENV=prod`, `AB_DEV_TRUST_TEST_HEADERS=0`, `AB_DEV_DEBUG=0`, `AB_AUTH_STUB=0`, `AB_HIBP_ENABLED=1`, `AB_PUBLIC_BASE_URL`, `AB_DEFAULT_HOSTS`, `AB_ALLOWED_ORIGINS`. With `AB_ENV=prod` the API stops auto-migrating (see [Upgrade procedure](#5-upgrade-procedure)).
2. Put a certificate in `data/certs/` (`edge.pem`, `edge-key.pem`; `scripts/dev-certs.sh` only makes development certificates). With `AB_ACME_ENABLED=1` the edge obtains certificates for verified custom domains itself.
3. `scripts/bootstrap.sh` (builds, runs the one-shot ClickHouse step on an existing stack, starts everything) or `docker compose up -d --build`.
3a. To serve on the standard ports, set `AB_HOST_PORT_EDGE_HTTPS=443` and `AB_HOST_PORT_EDGE_HTTP=80` in `.env`, then `docker compose up -d edge`. If you use a certificate file, `edge-key.pem` must be readable by the edge's non-root user (`chown 65532 data/certs/edge-key.pem`, or mode 644); otherwise the edge restarts with `permission denied`.
4. Open the host firewall for **TCP 443, UDP 443 and TCP 80** (`AB_HOST_PORT_EDGE_HTTPS` is published on both TCP and UDP for HTTP/3; port 80 maps to the edge's HTTP listener for ACME HTTP-01). Keep Postgres, Redis, NATS, ClickHouse, the API and the dashboard on `AB_PRIVATE_BIND=127.0.0.1` and reach them through a VPN or SSH tunnel.
5. Back up the `pgdata`, `chdata`, `natsdata` volumes. Redis holds only caches, counters and ACME state that can be re-issued.

Compose is a single point of failure by design. Use Kubernetes when you need more than one edge replica.

## 2. Kubernetes with Helm

Chart: `infra/helm/antibot` (published to `oci://ghcr.io/YOUR-ORG/antibot/charts/antibot` by the release workflow). Requires Kubernetes 1.26 or newer (mixed TCP/UDP LoadBalancer Services).

### What it deploys

| Component | Kind | Notes |
| --- | --- | --- |
| edge | Deployment, HPA, PDB, LoadBalancer Service, metrics Service | Service: TCP 443 (HTTPS, TLS-ALPN-01), UDP 443 (HTTP/3), TCP 80 (HTTP-01, redirects), UDP 3478 (STUN). `externalTrafficPolicy: Local` keeps the client IP. Containers listen on 8443/8088/9100 and run as uid 65532, read-only root filesystem. |
| api | Deployment, PDB, ClusterIP Service | `/v1/healthz` for all probes. |
| ingest | Deployment | the api image with the command `ingest`; a durable JetStream consumer, so replicas share the work and a restart loses nothing. |
| dashboard | Deployment, PDB, ClusterIP Service | the API target is the runtime `AB_API_URL` (no build-time value); the optional `apiAlias` `ExternalName` Service is only for pre-M4 images. |
| migration | Helm hook Jobs | see [Migration hook order](#migration-hook-order). |
| dev databases | StatefulSets | only with `dev.enabled=true`. |

Postgres, Redis, NATS (JetStream) and ClickHouse are **external** in production: managed services or your own operators. The chart does not run them (except `dev.enabled`).

### Install

```bash
# 1. Secrets. Either let the chart create them from values, or create one Secret yourself and reference it.
kubectl create namespace antibot
kubectl -n antibot create secret generic antibot-secrets \
  --from-literal=AB_IP_HASH_KEY="$(openssl rand -hex 32)" \
  --from-literal=AB_TOKEN_KEY="$(openssl rand -hex 32)" \
  --from-literal=AB_SESSION_SECRET="$(openssl rand -hex 32)" \
  --from-literal=AB_POOL_KEY="$(openssl rand -hex 32)" \
  --from-literal=AB_CAPTCHA_KEY="$(openssl rand -hex 32)" \
  --from-literal=AB_ACME_STORAGE_KEY="$(openssl rand -hex 32)" \
  --from-literal=AB_DATABASE_URL='postgres://antibot:...@pg.internal:5432/antibot?sslmode=require' \
  --from-literal=AB_REDIS_URL='rediss://:...@redis.internal:6379/0' \
  --from-literal=AB_NATS_URL='nats://nats.internal:4222' \
  --from-literal=AB_CLICKHOUSE_URL='http://clickhouse.internal:8123' \
  --from-literal=AB_CLICKHOUSE_PASSWORD='...'
# The edge's default certificate (for AB_DEFAULT_HOSTS and clients without SNI).
kubectl -n antibot create secret tls antibot-edge-tls --cert=fullchain.pem --key=privkey.pem

# 2. values.yaml
cat > values.yaml <<'YAML'
existingSecret: antibot-secrets
config:
  publicBaseUrl: https://antibot.example.com
  defaultHosts: antibot.example.com
  allowedOrigins: https://dashboard.example.com
  acmeEnabled: "1"
  acmeAgree: "1"
  acmeEmail: ops@example.com
externalServices:
  clickhouse: { database: antibot, user: antibot }
edge:
  tls: { existingSecret: antibot-edge-tls }
image:
  tag: "0.1.0"
YAML

# 3. Install (the migration hook Jobs run first).
helm install antibot oci://ghcr.io/YOUR-ORG/antibot/charts/antibot --version 0.1.0 -n antibot -f values.yaml --wait --timeout 20m
```

From a checkout, use `infra/helm/antibot` instead of the OCI reference. `values.yaml` of the chart documents every key; `values.schema.json` rejects unknown keys and bad enums.

Secrets are never embedded in rendered templates when `existingSecret` is set. When the chart creates the Secret from `secrets.*` / `externalServices.*`, those values are in the Helm release record, so prefer `existingSecret` (or an external-secrets operator) in production. An `existingSecret` must contain these keys: `AB_IP_HASH_KEY AB_TOKEN_KEY AB_SESSION_SECRET AB_DATABASE_URL AB_REDIS_URL AB_NATS_URL AB_CLICKHOUSE_URL AB_CLICKHOUSE_PASSWORD`; optional: `AB_FP_HASH_KEY AB_ACME_STORAGE_KEY AB_POOL_KEY AB_CAPTCHA_KEY AB_PAT_ISSUERS AB_GSB_API_KEY AB_SEED_PASSWORD OTEL_EXPORTER_OTLP_HEADERS`. Pods are not restarted automatically when only an `existingSecret` changes: `kubectl rollout restart deploy/<release>-edge ...`.

### Seeding the first organisation

```bash
kubectl -n antibot exec deploy/antibot-api -- docker-entrypoint.sh seed   # needs AB_SEED_PASSWORD in the Secret
```

Create real users through the dashboard afterwards and remove `AB_SEED_PASSWORD`.

### HSTS

The edge sends `Strict-Transport-Security` on every HTTPS and HTTP/3 response (redirects, challenge pages, decoys, 404s) and never on plain HTTP. `AB_EDGE_HSTS` sets the value: default `max-age=31536000` when `AB_ENV=prod`, off in dev, `off` disables it. `includeSubDomains` and `preload` are not set by default because custom domains belong to your customers; add them to the value only for domains you fully control. Once a browser has seen the header it refuses plain HTTP for that host until `max-age` expires, so test with a short `max-age` first. If a proxy terminates TLS in front of the edge, send HSTS there instead. Helm: `config.edgeHsts` (empty = the environment default, `off` disables it).

### QUIC capture

`AB_QUIC_CAPTURE` (default `1`) controls whether the edge records the client's QUIC Initial packet on the HTTP/3 UDP socket to derive `ja4q`/`qtp` and the `l1.quic.*` signals. `0` serves HTTP/3 on the bare UDP socket: no capture, those signals stay silent, everything else (Alt-Svc, HSTS, routing) is unchanged. Any other value stops the edge at startup. It exists to measure the cost of the capture wrapper on HTTP/3 throughput; leave it at `1` in production. Helm: `config.quicCapture`.

### External CAPTCHA providers and the interactive step

`AB_CAPTCHA_KEY` (32 characters or more) encrypts each organisation's CAPTCHA provider secret (AES-256-GCM, key derived with HKDF-SHA256). The API and the edge must have the same value. Compose: `.env`, which both services read; `scripts/bootstrap.sh` generates it on a fresh install and appends it on upgrades. Kubernetes: `secrets.captchaKey` in the Helm values, or `AB_CAPTCHA_KEY` in an `existingSecret`. Terraform: the `captcha_key` variable (32+ characters; null = generated). Production refuses the development placeholders (`dev-only`, `change-me`). Without the key, no provider can be saved and every organisation behaves as having no provider. Changing the key makes the stored provider secrets unreadable; see section 5.4 of [`runbook.md`](runbook.md).

`AB_ESCALATE_INTERACTIVE` (default `1`) controls the interactive step after a solved proof of work, for strict and balanced links whose browser sensor saw automation evidence. The step uses the organisation's provider when it has one and "use for interactive" is on, and the built-in puzzle otherwise. `0` turns the step off. Helm: `config.escalateInteractive` (empty = the edge default `1`).

### Cloaking verified crawlers (opt-in)

`AB_CLOAK_VERIFIED_AGENTS=1` answers **verified** crawlers and link-preview bots (Googlebot, Bingbot, Applebot, facebookexternalhit, Twitterbot, LinkedInBot, Slackbot, TelegramBot, WhatsApp, Google Safe Browsing) with a fixed page instead of the destination. Verification is unchanged (`l1.agent.verified`, or a trusted Web Bot Auth signature): only the response differs. Humans, whitelisted addresses and unverified bots keep their normal action.

`AB_CLOAK_HTML` holds the page inline; `AB_CLOAK_HTML_FILE` names a file read once at startup and wins when it is readable. A configured page is served at status **200**, `text/html; charset=utf-8`, `Cache-Control: no-store`, body verbatim. With neither set the agent gets the **byte-identical unknown-slug 404** (same status, headers and body as a link that does not exist; no device cookie, no debug header). Events carry `action=BLOCK` and `outcome=cloaked`; analytics count them as bot traffic and the decision log labels them "Cloaked".

The switch is off by default and applies to the whole deployment (not per link). `docker compose` reads the three variables from `.env`; Kubernetes: `config.cloakVerifiedAgents`, `config.cloakHtml`, `config.cloakHtmlFile` (an empty `cloakHtmlFile` omits the variable). Because the file is read at edge start, mount it into the container and restart the edge after changing it.

### Load balancer and ports

- **TCP 443, UDP 443 and TCP 80 must reach the edge.** HTTP/3 uses UDP on the same port number as HTTPS; browsers learn it from the `Alt-Svc` header (`AB_HTTP3_ALT_PORT`, defaulting to the public HTTPS port), so a load balancer that drops UDP simply leaves clients on HTTP/2. Mixed-protocol Services need a cloud controller that supports them (`MixedProtocolLBService`, GA in 1.26). Where it does not, set `edge.service.http3=false` and publish UDP through a second Service or a node port.
- **ACME**: HTTP-01 arrives on port 80 and TLS-ALPN-01 on port 443, both on the Service above. The load balancer must pass them through unmodified (no TLS termination, no redirect of `/.well-known/acme-challenge/`). Certificates and their encrypted private keys live in Redis (`AB_ACME_STORAGE_KEY`), shared by all edge replicas, so the edge pods need no volume.
- **Client IPs**: `externalTrafficPolicy: Local` is on by default. Put `AB_TRUSTED_PROXIES` (`config.trustedProxies`) only when a proxy that sets `X-Forwarded-For` sits in front of the Service.
- **STUN** (UDP 3478) is published for WebRTC address probing; set `edge.service.stun=false` to drop it.
- Metrics (edge 9100, ingest 9464) are cluster-internal Services; `prometheus.io/*` annotations are on the pods. The dashboard and API are ClusterIP: expose them through your own Ingress or Gateway (the chart does not install one; the edge terminates its own TLS).
- `networkPolicy.enabled=true` adds default-deny ingress plus the flows the platform needs (visitors to the edge, dashboard to the API, scrapers to metrics). Egress is not restricted.

### Migration hook order

Postgres migrations are drizzle migrations (`docker-entrypoint.sh migrate`). ClickHouse migrations are the one-shot `ch-migrate`, whose 005-style rollup backfill must run exactly once while nothing inserts into `decision_events` (`api/README.md`, "Upgrade order"; `scripts/lib/ch-migrate-step.sh` is the Compose version of the same procedure).

With `migration.mode=hook` (default) `helm upgrade` runs:

1. weight -30: hook copies of the ConfigMap and Secret that the migration Job needs (the release's own do not exist yet on `install`);
2. weight -20, `pre-upgrade` only: Job `<release>-ingest-pause` scales the ingest Deployment to 0 and waits until its pods are gone (ingest is a durable consumer, nothing is lost);
3. weight -10: Job `<release>-migrate` runs `migrate` (Postgres) and then `ch-migrate` (ClickHouse), each retried every 3 s up to `migration.retries` times;
4. the new revision is applied (new image, new config);
5. weight 10, `post-upgrade` and `post-rollback`: Job `<release>-ingest-resume` scales ingest back to `ingest.replicas`.

If the migration Job fails, the release fails with ingest at 0. Fix the cause and run `helm upgrade` again (or `helm rollback`, whose `post-rollback` hook restarts ingest); use `--atomic` to roll back automatically. Manual recovery: `kubectl -n antibot scale deploy/<release>-ingest --replicas=1`. The hook copies `<release>-migrate-env` and `<release>-migrate-config` stay behind after `helm uninstall` (Helm does not track hook resources): delete them with the namespace or by hand.

Other modes: `migration.mode=job` runs one Job per revision next to the Deployments (selected automatically with `dev.enabled`; services retry until it finishes), and `off` leaves migrations to you:

```bash
kubectl -n antibot scale deploy/antibot-ingest --replicas=0
kubectl -n antibot run migrate --rm -i --restart=Never --image=ghcr.io/YOUR-ORG/antibot/api:0.1.0 \
  --overrides='{"spec":{"containers":[{"name":"migrate","image":"ghcr.io/YOUR-ORG/antibot/api:0.1.0","args":["migrate"],"envFrom":[]}]}}'   # plus env from the Secret
# ...then the same with "ch-migrate"; finally helm upgrade and scale ingest back.
```

### Dev / smoke deployment

`dev.enabled=true` adds single-replica Postgres, Redis, NATS and ClickHouse StatefulSets with dev-only credentials, a self-signed edge certificate and dev-friendly defaults from `infra/helm/antibot/ci/dev-values.yaml`. **Smoke tests only.** `scripts/ci/smoke-kind.sh` builds the images, creates a kind cluster, installs this profile, seeds data, checks the edge through `kubectl port-forward` and cleans up. It needs docker, kind, kubectl and helm and opens no browser.

### Autoscaling and capacity

The edge HPA scales on CPU (default 2 to 10 replicas, 70 %). Size from the load report in `testing/load/`. The edge is stateless; Redis latency is the usual bottleneck, so keep Redis in the same zone. API and dashboard use fixed replicas (2); ingest scales by adding replicas of the same durable consumer.

### Collector time budgets on slow hosts

The decision engine gives each collector a time budget. A collector that misses its budget is recorded as degraded (`ab_edge_collector_errors_total{collector=...}` and the decision's `degraded` list) and contributes no signal; the decision still completes.

- `AB_DECISION_COLLECTOR_TIMEOUT_MS` (default 25, range 1..5000): budget per I/O collector (Redis lookups) in the request phase.
- `AB_DECISION_SENSOR_TIMEOUT_MS` (default 50, range 1..5000): the same budget for the sensor phase.

Observed on 2026-12-07 on a heavily loaded Docker Desktop host: with the 25 ms default, nearly every I/O collector (ip, proxy, navigation, trap, pool) timed out and request-phase decisions took about 1 s; with 250 ms the errors mostly disappeared. On a production host with local Redis the defaults are intended. Raise the budgets only when `ab_edge_collector_errors_total` grows steadily, and prefer fixing Redis latency first.

## 3. Terraform on an existing cluster

`infra/terraform/modules/antibot` creates the namespace, the application Secret (generating `AB_IP_HASH_KEY`, `AB_TOKEN_KEY`, `AB_SESSION_SECRET`, `AB_POOL_KEY`, `AB_CAPTCHA_KEY` and, with ACME, `AB_ACME_STORAGE_KEY` when you do not supply them), the optional edge TLS Secret, and the Helm release. No cert-manager or ingress controller is needed. The CAPTCHA key is the `captcha_key` variable (32+ characters; null = generated). `infra/terraform/examples/existing-cluster` is a complete root module.

```bash
cd infra/terraform/examples/existing-cluster
cp terraform.tfvars.example terraform.tfvars    # fill in the external service URLs and passwords
terraform init
terraform plan
terraform apply
```

Generated keys live in the Terraform state, so **use an encrypted remote backend** and restrict access to it. The example uses local state only for brevity. Creating the cluster itself (EKS, GKE, AKS) and the managed databases is out of scope: bring your own and pass their URLs.

## 4. Secrets and key rotation

| Secret | Effect of rotating | How |
| --- | --- | --- |
| `AB_TOKEN_KEY` | invalidates device cookies and challenge tokens; visitors re-verify once | change the Secret, restart edge, api, ingest |
| `AB_IP_HASH_KEY` | every `ipHash` changes; history no longer joins across the rotation | same; plan it at a retention boundary |
| `AB_SESSION_SECRET` | logs every dashboard user out | same |
| `AB_FP_HASH_KEY` | device hashes change (device history resets) | same |
| `AB_ACME_STORAGE_KEY` | stored certificate keys can no longer be decrypted; certificates are re-issued (mind CA rate limits) | rotate only when compromised |
| `AB_POOL_KEY` | pooled telemetry no longer matches older reports; `scripts/bootstrap.sh` generates a random key on a fresh install and `AB_ENV=prod` refuses placeholder values (`dev-only`, `change-me`) | same as the IP key |
| `AB_CAPTCHA_KEY` | stored organisation CAPTCHA secrets can no longer be decrypted; those organisations behave as having no provider until the secret is entered again | change the Secret on the API and the edge together and roll both; re-enter each provider secret in Organisation settings (runbook section 5.4) |
| database/Redis/NATS credentials | none for visitors | update the Secret, then `kubectl rollout restart` everything |

Compose rotation steps for the dev stack are in `docs/runbook-dev.md` ("Rotating dev keys"). The security and privacy documentation (`docs/security/`, when published) is the reference for retention and the rotation schedule. Rotate keys with `helm upgrade` after updating the Secret (with `existingSecret`: update, then `kubectl rollout restart deploy -l app.kubernetes.io/instance=<release>`; chart-created Secrets restart pods through the checksum annotation).

## 5. Upgrade procedure

Order for every upgrade (Compose and Kubernetes):

1. **Read the release notes** for configuration changes and new variables.
2. **Back up** Postgres (and ClickHouse if the retention matters).
3. **Pause ingest, migrate Postgres, then ClickHouse, with the new image, then start everything.** `scripts/bootstrap.sh` does this on Compose (`docker compose stop ingest`, build, one-shot `docker compose run --rm --no-deps api ch-migrate`, `docker compose up -d`). The Helm hooks do it on Kubernetes ([Migration hook order](#migration-hook-order)). The ClickHouse step must come while ingest is stopped: migration 005 backfills the rollups and creates their materialized views, and events inserted between the backfill and the view creation would be missing from the rollup. A fresh install needs nothing (empty database). If the one-shot step cannot run, the API and ingest migrate at start under a ClickHouse lock, with that ingest-gap caveat (`api/README.md`).
4. `helm upgrade antibot <chart> -n antibot -f values.yaml --version <new> --wait --timeout 20m --atomic`.
5. Check: `kubectl -n antibot get pods,jobs`, the edge `/healthz`, the dashboard, `/v1/healthz` (`status: ok`, all four dependencies `ok`).
6. Roll back with `helm rollback antibot <revision>` (ClickHouse migrations are additive; an older API/ingest keeps working against a migrated database).

## Assumptions about the parallel M4 work

The chart and workflows were written while T-050 to T-053 were still in progress. They rely on the contract in `docs/architecture.md` section 17 and on these assumptions; adjust the chart if the implementations differ.

- **HTTP/3 (T-050)**: the edge serves UDP on the same address as HTTPS, which the chart sets through `AB_EDGE_HTTPS_ADDR` (container port 8443, TCP and UDP). `AB_HTTP3_ENABLED` and `AB_HTTP3_ALT_PORT` are set from `config.http3Enabled` / `config.http3AltPort` (default: the public HTTPS port 443).
- **ACME (T-051)**: `AB_ACME_ENABLED`, `AB_ACME_CA`, `AB_ACME_EMAIL`, `AB_ACME_AGREE`, `AB_ACME_RATE_PER_MIN` and the secret `AB_ACME_STORAGE_KEY`; certificates stored in Redis, HTTP-01 on `AB_EDGE_HTTP_ADDR` (8088, published as port 80), TLS-ALPN-01 on the HTTPS listener. The Pebble CI job calls `testing/acme/run.sh` when it exists and assumes it finds Redis on `localhost:6379`.
- **Pooling (T-052)**: `AB_POOL_KEY` (secret), `AB_POOL_MIN_ORGS`, `AB_POOL_MAX_PER_ORG_MIN`; JetStream stream `AB_POOL` is created by the services, not by the chart.
- **Observability (T-053)**: `OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_SERVICE_NAME`, `OTEL_TRACES_SAMPLER=parentbased_traceidratio`, `OTEL_TRACES_SAMPLER_ARG` from `observability.otel.*`; edge metrics on 9100, ingest on 9464. Where the API serves `/metrics` is not fixed yet: `api.metrics.*` is off by default.
- **Dashboard image** (M4 fix 3): `/api/*` is proxied by a Route Handler that reads `AB_API_URL` on every request, so one image works anywhere and the `api` alias Service is off by default (`dashboard.apiAlias.enabled`, kept for pre-M4 images).

## CI/CD

`.github/workflows/ci.yml` (push to the default branch, pull requests): Go build/vet/`test -race`/govulncheck; Node lint/typecheck/tests against Postgres, Redis, NATS and ClickHouse; sensor unit and headless browser tests; harness self-test; Helm lint/template/kubeconform; Terraform fmt/validate; workflow lint; Pebble ACME test; image builds; kind smoke test (default branch and on demand). `release.yml` runs on `v*` tags: CI, multi-arch (amd64, arm64) images to GHCR with SBOM and provenance attestations, the chart as an OCI artifact, and GitHub release notes. `dependabot.yml` keeps actions, Go modules, npm, Dockerfiles and Terraform providers current. Every job is window-free: browsers are headless and `scripts/ci/assert-window-free.sh` fails the build on any headed switch.

Run the same checks locally: `scripts/ci/helm-check.sh`, `scripts/ci/terraform-check.sh`, `scripts/ci/lint-workflows.sh`, `scripts/ci/smoke-kind.sh`.

## Smoke test status

`scripts/ci/smoke-kind.sh` created a kind cluster (kind v0.33.0, node v1.37.0) successfully on the development machine, but `kind load docker-image` of the 305 MB api image did not finish within about 15 minutes under Docker Desktop (Windows, containerd image store), so the full in-cluster run was not completed there. The chart was validated by helm lint, kubeconform -strict (Kubernetes 1.33) and the negative tests instead. Run the smoke script on Linux CI (the `kind-smoke` job) or a faster Docker host before the first release.
