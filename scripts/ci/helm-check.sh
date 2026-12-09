#!/usr/bin/env bash
# Helm chart checks: lint (min, prod-like and dev values), kubeconform -strict on the rendered manifests, and
# negative tests (the chart must refuse unsafe or incomplete configurations).
#   scripts/ci/helm-check.sh
# Needs helm and kubeconform on PATH (KUBECONFORM_SCHEMAS=<dir> validates offline, see kubeconform-chart.sh).
set -euo pipefail
cd "$(dirname "$0")/../.."
chart=infra/helm/antibot
fail=0

for v in min prod dev; do
  echo "== helm lint ($v values)"
  out="$(helm lint "$chart" -f "$chart/ci/$v-values.yaml" --strict 2>&1)" || { echo "$out"; fail=1; }
  echo "$out" | tail -3
  if echo "$out" | grep -q 'level=WARN'; then echo "lint warnings for $v values" >&2; fail=1; fi
done

scripts/ci/kubeconform-chart.sh "${K8S_VERSION:-1.33.0}" || fail=1

expect_fail() { # description, expected message fragment, helm args...
  local what="$1" frag="$2"; shift 2
  local out
  if out="$(helm template rel "$chart" "$@" 2>&1)"; then
    echo "NEGATIVE TEST FAILED: $what rendered successfully" >&2; fail=1
  elif ! echo "$out" | grep -qi "$frag"; then
    echo "NEGATIVE TEST FAILED: $what failed with an unexpected message:" >&2; echo "$out" | tail -3 >&2; fail=1
  else
    echo "ok: $what is refused"
  fi
}
echo "== negative tests"
expect_fail "default values without secrets" "is required"
expect_fail "prod with devDebug=1" "must stay 0" -f "$chart/ci/prod-values.yaml" --set-string config.devDebug=1
expect_fail "prod without a TLS Secret" "edge.tls.existingSecret" -f "$chart/ci/prod-values.yaml" --set edge.tls.existingSecret=
expect_fail "ACME without a storage key" "acmeStorageKey" -f "$chart/ci/prod-values.yaml" --set secrets.acmeStorageKey=
expect_fail "schema: bad env" "env" -f "$chart/ci/prod-values.yaml" --set config.env=staging
expect_fail "schema: unknown key" "additional propert" -f "$chart/ci/prod-values.yaml" --set edgee.replicas=1

echo "== assertions on the rendered prod-like chart"
rendered="$(helm template rel "$chart" -n antibot -f "$chart/ci/prod-values.yaml" --is-upgrade)"
check() { echo "$rendered" | grep -Eq "$2" && echo "ok: $1" || { echo "ASSERTION FAILED: $1" >&2; fail=1; }; }
check "edge Service has UDP 443 for HTTP/3" 'protocol: UDP'
check "edge Service keeps client IPs (externalTrafficPolicy Local)" 'externalTrafficPolicy: Local'
check "edge Service exposes HTTP 80 for HTTP-01" 'port: 80,'
check "migration Job is a pre-upgrade hook" 'helm.sh/hook": pre-install,pre-upgrade'
check "ingest is paused before the migration" 'ingest-pause'
check "root filesystem is read-only" 'readOnlyRootFilesystem: true'
if echo "$rendered" | grep -Eq 'image: "?[^"]*:latest'; then echo "ASSERTION FAILED: a :latest image tag" >&2; fail=1; fi
exit "$fail"
