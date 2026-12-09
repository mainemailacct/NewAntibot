#!/usr/bin/env bash
# Fails when a workflow or CI script could open a visible browser window.
#   scripts/ci/assert-window-free.sh
# Hosted runners have no display, so a headed launch would fail anyway; this keeps the intent explicit and local runs
# (act, self-hosted runners) window-free too.
set -euo pipefail
cd "$(dirname "$0")/../.."
bad=0
while IFS= read -r hit; do echo "headed browser use: $hit" >&2; bad=1; done < <(
  grep -rnE 'test:browser:headed|AB_CHECK_BROWSER=1|headless[:=] *false|--headed|--human|--allow-headed|xvfb-run' \
    .github scripts/ci --include='*.yml' --include='*.yaml' --include='*.sh' 2>/dev/null | grep -v 'assert-window-free.sh' || true)
[ "$bad" -eq 0 ] && echo "ok: no workflow or CI script opens a browser window"
exit "$bad"
