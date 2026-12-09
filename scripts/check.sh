#!/usr/bin/env bash
# Full local verification: gofmt, go vet, go test, npm lint/typecheck/test, openapi lint.
# Window-free by default: only headless browsers are used. AB_CHECK_BROWSER=1 additionally runs the
# headed (visible) sensor browser suite (npm run test:browser:headed -w sensor).
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== gofmt =="
unformatted="$(gofmt -l . | grep -v -E "node_modules|^.(worktrees|claude|tmp)[/\\]" || true)"
if [ -n "$unformatted" ]; then echo "gofmt needed:"; echo "$unformatted"; exit 1; fi
echo "== go vet =="
go vet ./...
echo "== go test =="
go test ./...
echo "== npm lint =="
npm run lint
echo "== npm typecheck =="
npm run typecheck
echo "== npm test =="
npm test
echo "== openapi lint =="
npm run lint:openapi
if [ "${AB_CHECK_BROWSER:-0}" = "1" ]; then
  echo "== headed sensor browser suite (AB_CHECK_BROWSER=1: opens browser windows) =="
  npm run test:browser:headed -w sensor
else
  echo "(headed browser suite skipped: set AB_CHECK_BROWSER=1 to open browser windows)"
fi
echo "All checks passed."
