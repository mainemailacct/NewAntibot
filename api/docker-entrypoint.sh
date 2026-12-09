#!/bin/sh
# Runs the API server (default), the ingest worker, migrations or the demo seed scripts from the same image.
set -e
case "${1:-server}" in
  server) exec node dist/server.js ;;
  ingest) exec node dist/workers/ingest.js ;;
  migrate) exec node dist/db/migrate-cli.js ;;
  ch-migrate) exec node dist/clickhouse/migrate-cli.js ;;
  seed) exec node dist-cli/scripts/seed.js ;;
  seed-events) shift; exec node dist-cli/scripts/seed-events.js "$@" ;;
  resync) exec node dist-cli/scripts/resync.js ;;
  *) exec "$@" ;;
esac
