#!/usr/bin/env bash
# terraform fmt -check, init -backend=false and validate for the module and the example.
#   scripts/ci/terraform-check.sh
set -euo pipefail
cd "$(dirname "$0")/../../infra/terraform"
echo "== terraform fmt -check -recursive"
terraform fmt -check -recursive -diff
for dir in modules/antibot examples/existing-cluster; do
  echo "== terraform validate ($dir)"
  terraform -chdir="$dir" init -backend=false -input=false >/dev/null
  terraform -chdir="$dir" validate
done
