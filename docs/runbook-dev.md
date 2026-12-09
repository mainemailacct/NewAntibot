# Dev runbook

All commands run from the repo root; compose project name is `antibot` by default (`COMPOSE_PROJECT_NAME` in `.env`; containers have no fixed names, address them as services: `docker compose exec <service> ...`). Host ports come from the `AB_HOST_PORT_*` variables in `.env`; the URLs below assume the defaults.

## Start / stop / reset
- Start everything: `scripts/bootstrap.sh` (or `docker compose up -d --build`).
- Stop only the app services (keep infra): `docker compose stop edge api ingest dashboard`.
- Restart one service after code changes: `docker compose up -d --build api ingest` (edge: `edge`, dashboard: `dashboard`).
- Status: `docker compose ps`. Infra only: `scripts/dev-infra.sh up|status`.
- Full reset (destroys all data, including the shared databases): `docker compose down -v`, then `scripts/bootstrap.sh`. Do not do this while other work uses the shared infra.

## Logs
`docker compose logs -f edge`, `... api ingest dashboard`. Logs carry `ipHash`, never raw IPs. Edge metrics: http://localhost:9100/metrics. Dev decisions: `curl localhost:8088/__ab/dev/decisions?slug=<slug>&limit=20`.

## Seeding
- Demo org/user/links (idempotent): `docker compose exec -T api docker-entrypoint.sh seed` (`AB_SEED_PASSWORD` in `.env` is the demo password). On a development host: `set -a; . ./.env; set +a; npm run seed -w @antibot/api`.
- Synthetic traffic: `scripts/bootstrap.sh --with-demo-traffic`, or `docker compose exec -T api docker-entrypoint.sh seed-events --org <orgId> --links <id,id> --days 7 --per-day 2000` (add `--live --rate 20` to trickle live events).
- Re-publish all link config to Redis: `docker compose exec -T api docker-entrypoint.sh resync`.

## Migrations
Postgres migrations are applied automatically when the API starts with `AB_ENV=dev`. Manually: `docker compose run --rm api migrate`, or `npm run db:migrate -w @antibot/api` on the host. ClickHouse DDL lives in `contracts/clickhouse` (applied at first start of the volume and by the ingest/seed code).

## After a Docker restart
Every service, including postgres, redis, nats and clickhouse, has `restart: unless-stopped`, so the stack comes back by itself. Containers created before that policy existed keep their old policy (`no`): run `scripts/bootstrap.sh` (or `docker compose up -d`) once to recreate them with the new one, or start them by hand with `docker start`. Check with `docker inspect -f '{{.HostConfig.RestartPolicy.Name}}' <container>`.

## Rotating dev keys
Delete the key lines in `.env` (or the whole file), run `scripts/bootstrap.sh`, then `docker compose up -d --force-recreate edge api ingest`. Rotating `AB_IP_HASH_KEY` changes every ipHash (history no longer joins); rotating `AB_TOKEN_KEY` invalidates device cookies and tokens; `AB_SESSION_SECRET` logs everyone out. Regenerate certs with `scripts/dev-certs.sh --force`.

## Cleaning worktrees
`git worktree list`; remove a finished one with `git worktree remove .worktrees/<name>` and delete the branch with `git branch -d <branch>`. `data/` and `.env` are per-worktree and gitignored. Never stop other projects' processes that share the host's ports; give a second copy its own `COMPOSE_PROJECT_NAME` and ports.

## Release export
`scripts/export-release.sh <empty-dir>` writes a clean copy of the committed tree (without `docs/tasks`, `docs/plan.md`) and fails if its leak scan finds `.env`, keys, datasets, absolute user paths or secrets.
