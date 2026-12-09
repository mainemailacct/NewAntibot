#!/usr/bin/env bash
# Kind smoke test of the Helm chart (dev.enabled=true: in-chart databases).
#   scripts/ci/smoke-kind.sh
# Builds antibot-{edge,api,dashboard}:$TAG from the Dockerfiles, creates the kind cluster $CLUSTER, loads the images,
# installs the chart with ci/dev-values.yaml, waits for every pod, seeds the demo data, port-forwards the edge Service and
# checks that the edge answers over HTTPS (curl -k) with a decision for a seeded link. Then it upgrades the release once
# (exercises the migration Job again) and cleans up: cluster, port-forwards and the local image tags.
#
# Needs docker, kind, kubectl and helm on PATH. Window-free: no browser is involved.
# Environment (defaults in brackets):
#   CLUSTER [ab-t054]   TAG [t054]   SKIP_BUILD [0]   KEEP [0] keep the cluster and the images
#   LOCAL_HTTPS_PORT [28443]   LOCAL_HTTP_PORT [28088]   TIMEOUT [10m]
set -euo pipefail
cd "$(dirname "$0")/../.."
export MSYS_NO_PATHCONV=1

CLUSTER="${CLUSTER:-ab-t054}"
TAG="${TAG:-t054}"
TIMEOUT="${TIMEOUT:-10m}"
HTTPS_PORT="${LOCAL_HTTPS_PORT:-28443}"
HTTP_PORT="${LOCAL_HTTP_PORT:-28088}"
NS=antibot
REL=antibot
CHART=infra/helm/antibot
PF_PIDS=()
CONTEXT="kind-$CLUSTER"

log() { printf '\n== %s\n' "$*"; }

cleanup() {
  local rc=$?
  for p in "${PF_PIDS[@]:-}"; do [ -n "$p" ] && kill "$p" >/dev/null 2>&1 || true; done
  if [ "$rc" -ne 0 ]; then
    echo "smoke test FAILED (exit $rc); pod state:" >&2
    kubectl --context "$CONTEXT" -n "$NS" get pods -o wide >&2 2>/dev/null || true
    kubectl --context "$CONTEXT" -n "$NS" get jobs >&2 2>/dev/null || true
    for d in edge api ingest dashboard; do
      echo "--- logs $d" >&2
      kubectl --context "$CONTEXT" -n "$NS" logs "deploy/$REL-$d" --tail=25 >&2 2>/dev/null || true
    done
    kubectl --context "$CONTEXT" -n "$NS" logs -l app.kubernetes.io/component=migrate --tail=25 >&2 2>/dev/null || true
  fi
  if [ "${KEEP:-0}" != "1" ]; then
    log "cleanup"
    kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
    docker rmi -f "antibot-edge:$TAG" "antibot-api:$TAG" "antibot-dashboard:$TAG" >/dev/null 2>&1 || true
  fi
  exit "$rc"
}
trap cleanup EXIT

if kind get clusters 2>/dev/null | grep -qx "$CLUSTER"; then
  echo "kind cluster $CLUSTER already exists; refusing to reuse it" >&2
  trap - EXIT
  exit 1
fi

if [ "${SKIP_BUILD:-0}" != "1" ]; then
  log "building images (tag $TAG)"
  docker build -q -f edge/Dockerfile -t "antibot-edge:$TAG" .
  docker build -q -f api/Dockerfile -t "antibot-api:$TAG" .
  docker build -q -f dashboard/Dockerfile --build-arg AB_API_URL=http://api:4000 -t "antibot-dashboard:$TAG" .
fi

log "creating kind cluster $CLUSTER"
kind create cluster --name "$CLUSTER" --wait 180s

log "loading images"
images=("antibot-edge:$TAG" "antibot-api:$TAG" "antibot-dashboard:$TAG")
for dep in postgres:17 redis:7-alpine nats:2-alpine clickhouse/clickhouse-server:24.8 registry.k8s.io/kubectl:v1.33.0; do
  docker image inspect "$dep" >/dev/null 2>&1 || docker pull -q "$dep" >/dev/null
  images+=("$dep")
done
for img in "${images[@]}"; do kind load docker-image --name "$CLUSTER" "$img" >/dev/null; done

helm_args=(
  "$REL" "$CHART" --kube-context "$CONTEXT" -n "$NS" --create-namespace
  -f "$CHART/ci/dev-values.yaml"
  --set image.pullPolicy=Never --set "image.tag=$TAG"
  --set edge.image.repository=antibot-edge
  --set api.image.repository=antibot-api
  --set dashboard.image.repository=antibot-dashboard
  --wait --wait-for-jobs --timeout "$TIMEOUT"
)

log "helm install (dev.enabled=true)"
helm upgrade --install "${helm_args[@]}"

log "pods and jobs"
kubectl --context "$CONTEXT" -n "$NS" get pods
kubectl --context "$CONTEXT" -n "$NS" get jobs
kubectl --context "$CONTEXT" -n "$NS" wait --for=condition=Ready pod --all --timeout=120s

log "seed demo data"
kubectl --context "$CONTEXT" -n "$NS" exec "deploy/$REL-api" -- docker-entrypoint.sh seed | tail -15

log "edge through kubectl port-forward"
kubectl --context "$CONTEXT" -n "$NS" port-forward "svc/$REL-edge" "$HTTPS_PORT:443" "$HTTP_PORT:80" >/dev/null 2>&1 &
PF_PIDS+=("$!")
for _ in $(seq 1 30); do
  curl -sk -o /dev/null "https://localhost:$HTTPS_PORT/healthz" && break
  sleep 1
done
code="$(curl -sk -o /dev/null -w '%{http_code}' "https://localhost:$HTTPS_PORT/healthz")"
echo "https /healthz -> $code"
[ "$code" = "200" ]

# A seeded link: ask Postgres (from inside the API pod) for one link's host and slug.
row="$(kubectl --context "$CONTEXT" -n "$NS" exec "deploy/$REL-api" -- node --input-type=module -e "
import pg from 'postgres';const sql=pg(process.env.AB_DATABASE_URL);
const r=await sql\`select host, slug from links where status = 'active' order by id limit 1\`;
console.log(r[0]?r[0].host+' '+r[0].slug:'');await sql.end();" 2>/dev/null | tail -1 | tr -d '')"
echo "seeded link (host slug): ${row:-<none>}"
if [ -z "$row" ]; then echo "no seeded link found" >&2; exit 1; fi
host="${row% *}"; slug="${row#* }"
hdr="$(curl -sk -D - -o /dev/null "https://localhost:$HTTPS_PORT/$slug" -H "Host: $host" | head -20 | tr -d '')"
echo "$hdr" | head -8
status="$(echo "$hdr" | head -1 | awk '{print $2}')"
echo "https /$slug (Host: $host) -> HTTP $status"
case "$status" in 200|301|302|303|307|308) ;; *) echo "unexpected status for a seeded link" >&2; exit 1 ;; esac

log "helm upgrade (second migration Job revision)"
helm upgrade "${helm_args[@]}" --set ingest.replicas=1
kubectl --context "$CONTEXT" -n "$NS" get jobs
kubectl --context "$CONTEXT" -n "$NS" wait --for=condition=Ready pod --all --timeout=120s

echo
echo "smoke test passed"
