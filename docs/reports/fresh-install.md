# Fresh-install test (clean clone, isolated stack)

Goal: prove that a stranger can `git clone` the published repository and install it with the README procedure,
without touching anything else on the machine. Run on Windows 11 + Docker Desktop (Linux containers, 7.6 GB VM),
Git Bash 5.3, with **Node/npm removed from `PATH`** for the install.

## Method

1. `scripts/export-release.sh <scratch>/export` (leak scan passed, 588 files, 6 MB; `docs/tasks`, `docs/plan.md` excluded).
2. `git init` + commit in the export (`-c user.name=release-test -c user.email=release-test@example.invalid`).
3. `git clone -c core.autocrlf=true export clone` (0 files with CRLF in the working tree: `.gitattributes` pins LF).
4. In the clone, with an isolated configuration set in the shell before the first run
   (`COMPOSE_PROJECT_NAME=abfresh`, all host ports +10000: 18443, 18088, 19100, 14000, 13000, 15432, 16379, 14222, 18222, 18123, 19000):
   `bash scripts/bootstrap.sh --with-demo-traffic`.
5. Tear down only that project: `docker compose -p abfresh down -v --rmi local`; scratch directories deleted.

The running development stack (project `antibot`, standard ports) was never touched: `docker compose ls` showed the same
single `antibot running(8)` project before and after.

## Results

| Phase | Time |
|---|---|
| `git clone` of the export | 10 s |
| bootstrap first run (preflight, certs, 160 MB of datasets, 3 image builds, 8 containers healthy, seed, 14 000 demo events) | 435 s |
| bootstrap second run (idempotent: keeps `.env`, certs, data; images cached) | 33 s |
| `go build ./... && go vet ./...` in the clone | 55 s |
| `npm ci` in the clone (only needed for development/tests) | 196 s |

(An earlier first run that still seeded through host `npm ci` took 853 s; seeding now runs inside the api container.)

Resource usage after install: images api 302 MB, dashboard 217 MB, edge 17 MB (plus the stock postgres/redis/nats/clickhouse images);
Docker volumes 645 MB (ClickHouse with 14 000 events); `data/` 142 MB (DB-IP Lite); container RAM at idle: clickhouse 215 MB,
postgres 72 MB, api 44 MB, dashboard 35 MB, ingest 22 MB, nats 13 MB, edge 12 MB, redis 11 MB (about 425 MB in total).
Docker build cache grew by about 5 GB.

Checks (all on the shifted ports):

- all 8 services `healthy`;
- API `GET /v1/healthz` -> `{"status":"ok","deps":{postgres,redis,clickhouse,nats: ok}}`; edge `/healthz` -> `ok` (HTTP and HTTPS with the clone's CA),
  `/readyz` -> `{"nats":true,"redis":true}`; dashboard `/login` -> 200;
- login as `demo@antibot.local` with the generated `AB_SEED_PASSWORD`; link `fresh-test` created through `POST /v1/links`;
- `curl` to the short link -> decoy (`action=DECEIVE`, `automation_tool`, risk 98);
- a normally launched host Microsoft Edge (temporary `--user-data-dir`, closed afterwards, the CA's SPKI passed with
  `--ignore-certificate-errors-spki-list` instead of installing the CA) -> `action=ALLOW outcome=destination`;
- the two events appear in `/v1/analytics/overview?linkId=...` (clicks 2, human 1, bots 1) and the 14 000 demo events in the overview.

## Problems found and fixed

| Problem | Fix |
|---|---|
| Fixed `container_name:` and fixed host ports: no second copy possible | removed `container_name`; ports from `AB_HOST_PORT_*`; project name from `COMPOSE_PROJECT_NAME`; image tags follow the project name |
| Infra/API/dashboard published on all interfaces | `AB_PRIVATE_BIND=127.0.0.1`; only edge 8443/8088 use `AB_PUBLIC_BIND=0.0.0.0` |
| Host Node needed only for the seed (5 min `npm ci` on Windows) | seed scripts compiled into the api image (`tsconfig.scripts.json`, `docker-entrypoint.sh seed|seed-events|resync`) |
| Dev switches hard-coded in compose | `AB_ENV`, `AB_DEV_DEBUG`, `AB_DEV_TRUST_TEST_HEADERS`, `AB_AUTH_STUB` read from `.env`, documented with a warning |
| `sed -i`, `/tmp` and `docker inspect antibot-edge` in scripts (GNU-only / fixed names) | portable awk/mktemp, `docker compose ps` |
| `openssl x509 -ext` (missing in LibreSSL) in `dev-certs.sh` | `-text` |
| No preflight | docker/compose v2/daemon, bash version, free ports (names the variable to change), RAM and disk hints |
| Host-specific details in `docs/reports/m1/apple-check.md` and `dev-certs.sh` usage | placeholders (`<LAN-IP>`, 192.168.1.50) |

Known limitations: `--with-demo-traffic` is not idempotent (each run adds another 14 000 synthetic events); the macOS/Linux
paths were reviewed and linted but not executed (only Windows + Git Bash was available).
