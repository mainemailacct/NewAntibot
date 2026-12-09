#!/usr/bin/env bash
# Render the Helm chart with each CI values file and validate the manifests with kubeconform (-strict).
#   scripts/ci/kubeconform-chart.sh [kubernetes-version]
# Environment: KUBECONFORM_SCHEMAS=<dir> validates against a local copy of
# yannh/kubernetes-json-schema (<dir>/v<ver>-standalone-strict/<kind>[-<group>]-<version>.json) instead of the network.
set -euo pipefail
cd "$(dirname "$0")/../.."
chart=infra/helm/antibot
k8s="${1:-1.33.0}"
loc=(-schema-location default)
if [ -n "${KUBECONFORM_SCHEMAS:-}" ]; then
  loc=(-schema-location "$KUBECONFORM_SCHEMAS/{{.NormalizedKubernetesVersion}}-standalone{{.StrictSuffix}}/{{.ResourceKind}}{{.KindSuffix}}.json")
fi
rc=0
for values in min prod dev; do
  for flag in "" "--is-upgrade"; do
    echo "== helm template ($values${flag:+ $flag}) | kubeconform -strict (k8s $k8s)"
    helm template rel "$chart" -n antibot -f "$chart/ci/$values-values.yaml" $flag \
      | kubeconform -strict -summary -kubernetes-version "$k8s" "${loc[@]}" - || rc=1
  done
done
exit "$rc"
