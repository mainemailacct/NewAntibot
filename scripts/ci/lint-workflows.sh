#!/usr/bin/env bash
# actionlint over .github/workflows plus the window-free assertion.
#   scripts/ci/lint-workflows.sh        (actionlint on PATH, or ACTIONLINT=/path/to/actionlint)
set -euo pipefail
cd "$(dirname "$0")/../.."
"${ACTIONLINT:-actionlint}" -color .github/workflows/*.yml
scripts/ci/assert-window-free.sh
