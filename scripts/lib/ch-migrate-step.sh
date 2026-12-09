#!/usr/bin/env bash
# Sourced by scripts/bootstrap.sh (and tested by api/test/bootstrap-step.test.ts).
#
# ch_migrate_step: on an EXISTING stack (an ingest container exists), apply the ClickHouse migrations once, with the new image, while the
# ingest worker is stopped. Ingest is a durable JetStream consumer, so stopping it loses nothing; with it stopped nothing inserts into
# decision_events while migration 005 backfills the M3 rollups and creates their materialized views, so the rollup is exact. The runtime
# runners in the API and ingest then find the views and skip the backfill (they would otherwise do it themselves under a ClickHouse lock).
# `docker compose up -d` afterwards restarts ingest. A fresh install (no ingest container yet) needs nothing: the DB is empty.
# Never fatal: if the one-shot step cannot run, the runtime runners migrate under the same lock (with the ingest-gap caveat in api/README.md).
ch_migrate_step() {
  if [ -z "$(docker compose ps -a -q ingest 2>/dev/null || true)" ]; then
    return 0
  fi
  echo "upgrade: stopping ingest and applying the ClickHouse migrations with the new image (one-shot)..."
  docker compose stop ingest >/dev/null 2>&1 || true
  if [ -n "${BUILD:-}" ]; then
    # shellcheck disable=SC2086  # $BUILD is empty or a single flag
    if ! docker compose build api; then
      echo "warning: could not build the api image; the ClickHouse migration will run in the API/ingest at start (under a lock)" >&2
      return 0
    fi
  fi
  # Recreating clickhouse races with the port release of the old container (Docker Desktop: "bind: Only one usage of each socket
  # address"), exactly like step 3 of bootstrap.sh: retry a few times (idempotent). Fix-list 23.
  local attempt up_ok=0
  for attempt in 1 2 3; do
    if docker compose up -d --no-deps clickhouse >/dev/null 2>&1; then up_ok=1; break; fi
    [ "$attempt" = 3 ] || { echo "upgrade: recreating clickhouse failed (attempt $attempt/3); retrying in ${CH_RETRY_SLEEP:-8} s..." >&2; sleep "${CH_RETRY_SLEEP:-8}"; }
  done
  if [ "$up_ok" != 1 ]; then
    echo "warning: clickhouse could not be recreated after 3 attempts; skipping the one-shot migration (the runtime runners migrate under a lock)" >&2
    return 0
  fi
  local health="" _
  for _ in $(seq 1 40); do
    health="$(docker compose ps --format '{{.Health}}' clickhouse 2>/dev/null | head -n1 | tr -d '\r')"
    [ "$health" = "healthy" ] && break
    sleep 3
  done
  if [ "$health" != "healthy" ]; then
    echo "warning: clickhouse is not healthy; skipping the one-shot migration" >&2
    return 0
  fi
  if docker compose run --rm --no-deps api ch-migrate; then
    echo "upgrade: ClickHouse migrations applied"
  else
    echo "warning: the one-shot ClickHouse migration failed; the API/ingest will retry at start (under a lock)" >&2
  fi
  return 0
}
