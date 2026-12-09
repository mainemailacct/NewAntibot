#!/usr/bin/env bash
# Manage the shared dev infrastructure (postgres, redis, nats, clickhouse).
# Usage: scripts/dev-infra.sh up|down|status|reset
set -euo pipefail
cd "$(dirname "$0")/.."

case "${1:-status}" in
  up)
    docker compose up -d --wait
    docker compose ps
    ;;
  down)
    docker compose down
    ;;
  status)
    docker compose ps
    ;;
  reset)
    echo "Destroying all dev data volumes..."
    docker compose down -v
    docker compose up -d --wait
    docker compose ps
    ;;
  *)
    echo "usage: $0 up|down|status|reset" >&2
    exit 2
    ;;
esac
