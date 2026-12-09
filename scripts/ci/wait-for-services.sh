#!/usr/bin/env bash
# Wait until the CI service containers answer: postgres 5432, redis 6379, nats 8222 (/healthz), clickhouse 8123 (/ping).
#   scripts/ci/wait-for-services.sh [timeout-seconds]
set -euo pipefail
deadline=$((SECONDS + ${1:-120}))
wait_for() { # name, command...
  local name="$1"; shift
  until "$@" >/dev/null 2>&1; do
    if [ "$SECONDS" -ge "$deadline" ]; then echo "timed out waiting for $name" >&2; exit 1; fi
    sleep 2
  done
  echo "ready: $name"
}
wait_for postgres bash -c 'exec 3<>/dev/tcp/127.0.0.1/5432'
wait_for redis bash -c 'exec 3<>/dev/tcp/127.0.0.1/6379'
wait_for nats curl -fsS http://127.0.0.1:8222/healthz
wait_for clickhouse curl -fsS http://127.0.0.1:8123/ping
