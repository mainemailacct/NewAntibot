#!/usr/bin/env bash
# One-shot local setup + start of the full ANTIBOT stack. Idempotent.
#   scripts/bootstrap.sh [--with-demo-traffic] [--no-build] [--skip-data] [--skip-preflight]
# Needs only Docker (compose v2), openssl, curl and bash on the host; Node is NOT required.
# Steps: preflight -> .env (fresh random dev keys if missing) -> dev certs -> data download (skipped if present)
#        -> docker compose up -d --build -> wait healthy -> seed demo org -> print URLs.
# Host ports / bind addresses / compose project come from .env. When .env is CREATED, any of these
# variables set in the shell are copied into it (and the host-side URLs are derived from them):
#   AB_HOST_PORT_EDGE_HTTPS AB_HOST_PORT_EDGE_HTTP AB_HOST_PORT_EDGE_METRICS AB_HOST_PORT_API
#   AB_HOST_PORT_DASHBOARD AB_HOST_PORT_POSTGRES AB_HOST_PORT_REDIS AB_HOST_PORT_NATS
#   AB_HOST_PORT_NATS_MONITOR AB_HOST_PORT_CLICKHOUSE_HTTP AB_HOST_PORT_CLICKHOUSE_NATIVE
#   AB_PUBLIC_BIND AB_PRIVATE_BIND COMPOSE_PROJECT_NAME AB_HOST_PORT_EDGE_STUN (UDP)
# An existing .env is never overwritten (its values win over the shell).
set -euo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'

DEMO=0; BUILD="--build"; SKIPDATA=0; PREFLIGHT=1
for a in "$@"; do
  case "$a" in
    --with-demo-traffic) DEMO=1 ;;
    --no-build) BUILD="" ;;
    --skip-data) SKIPDATA=1 ;;
    --skip-preflight) PREFLIGHT=0 ;;
    -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
    *) echo "unknown option: $a" >&2; exit 2 ;;
  esac
done

# name=default pairs for every configurable host port
PORT_VARS="AB_HOST_PORT_EDGE_HTTPS=8443 AB_HOST_PORT_EDGE_HTTP=8088 AB_HOST_PORT_EDGE_METRICS=9100 AB_HOST_PORT_API=4000 AB_HOST_PORT_DASHBOARD=3000 AB_HOST_PORT_POSTGRES=5432 AB_HOST_PORT_REDIS=6379 AB_HOST_PORT_NATS=4222 AB_HOST_PORT_NATS_MONITOR=8222 AB_HOST_PORT_CLICKHOUSE_HTTP=8123 AB_HOST_PORT_CLICKHOUSE_NATIVE=9000"
# Milestone 3 env defaults appended to an existing .env when missing (mirrors .env.example)
M3_ENV="AB_POW_ALG=sha256 AB_POW_SHA_BITS=17-21 AB_POW_ARGON_BITS=3-6 AB_INTERACTIVE_ENABLED=0 AB_SENSOR_VARIANTS=64 AB_BOTAUTH_FETCH=1 AB_DECOY_GENERATED=1 AB_MODEL_DIR=./ml/models AB_HIBP_ENABLED=0"
# Milestone 4 env defaults appended to an existing .env when missing (T-056: without AB_POOL_KEY an upgraded install silently has pooling off)
M4_ENV="AB_POOL_MIN_ORGS=3 AB_POOL_MAX_PER_ORG_MIN=600 AB_API_METRICS_ADDR=:9465"
OTHER_VARS="AB_PUBLIC_BIND AB_PRIVATE_BIND COMPOSE_PROJECT_NAME AB_HOST_PORT_EDGE_STUN"

die() { echo "error: $*" >&2; exit 1; }
warn() { echo "warning: $*" >&2; }
rnd() { openssl rand -hex "${1:-24}"; }

# setenv KEY VALUE: replace or append KEY=VALUE in .env (no `sed -i`: GNU/BSD differ)
setenv() {
  local tmp
  tmp="$(mktemp ".env.XXXXXX")"
  awk -v k="$1" -v v="$2" 'BEGIN{FS=OFS="="; d=0} $1==k{print k"="v; d=1; next} {print} END{if(!d) print k"="v}' .env >"$tmp" && mv "$tmp" .env
}
envval() { grep -E "^$1=" .env | tail -1 | cut -d= -f2-; }
# port VAR DEFAULT: effective host port (the .env has been sourced into the environment)
port() { eval "echo \"\${$1:-$2}\""; }

# ---------------------------------------------------------------- 0. preflight (tools)
IS_WINDOWS=0
case "$(uname -s 2>/dev/null)" in MINGW*|MSYS*|CYGWIN*) IS_WINDOWS=1 ;; esac

if [ "$PREFLIGHT" = 1 ]; then
  for c in docker openssl curl; do command -v "$c" >/dev/null 2>&1 || die "missing prerequisite: $c (see README, Prerequisites)"; done
  if [ "${BASH_VERSINFO[0]}" -lt 4 ]; then
    if [ "$IS_WINDOWS" = 1 ]; then die "bash ${BASH_VERSION} is too old; use Git Bash from Git for Windows (bash 4+)"; fi
    warn "bash ${BASH_VERSION} (macOS system bash 3.2?) - the scripts are 3.2-compatible, but 'brew install bash' is safer"
  fi
  [ "$IS_WINDOWS" = 1 ] && echo "preflight: bash ${BASH_VERSION} (Windows)"
  compose_ver="$(docker compose version --short 2>/dev/null || true)"
  [ -n "$compose_ver" ] || die "'docker compose' (Compose v2 plugin) not found; the old docker-compose v1 is not supported"
  case "$compose_ver" in v*) compose_ver="${compose_ver#v}" ;; esac
  [ "${compose_ver%%.*}" -ge 2 ] 2>/dev/null || die "Docker Compose v2+ required (found $compose_ver)"
  docker info >/dev/null 2>&1 || die "the Docker daemon is not running (start Docker Desktop / the docker service)"
  mem_bytes="$(docker info --format '{{.MemTotal}}' 2>/dev/null || echo 0)"
  if [ "${mem_bytes:-0}" -gt 0 ] 2>/dev/null && [ "$mem_bytes" -lt 6000000000 ]; then
    warn "Docker has only $((mem_bytes / 1000000000)) GB RAM; about 8 GB is recommended (Docker Desktop > Settings > Resources)"
  fi
  free_kb="$(df -Pk . 2>/dev/null | awk 'NR==2{print $4}')"
  if [ -n "${free_kb:-}" ] && [ "$free_kb" -lt 15000000 ] 2>/dev/null; then
    warn "only $((free_kb / 1000000)) GB free on this disk; the images, data and node_modules need about 15 GB"
  fi
fi

# ---------------------------------------------------------------- 1. .env
if [ ! -s .env ]; then
  [ -f .env.example ] || die ".env.example missing (run from a complete checkout)"
  cp .env.example .env
  setenv AB_IP_HASH_KEY "$(rnd 24)"
  setenv AB_TOKEN_KEY "$(rnd 24)"
  setenv AB_SESSION_SECRET "$(rnd 32)"
  setenv AB_FP_HASH_KEY "$(rnd 24)"
  setenv AB_POOL_KEY "$(rnd 24)"
  setenv AB_CAPTCHA_KEY "$(rnd 24)"
  setenv AB_SEED_PASSWORD "$(rnd 8)"
  # shell overrides -> .env, plus derived host-side URLs
  for kv in $PORT_VARS; do
    k="${kv%%=*}"; v="$(eval "echo \"\${$k:-}\"")"
    if [ -n "$v" ]; then
      case "$v" in *[!0-9]*) die "$k must be a port number, got '$v'" ;; esac
      setenv "$k" "$v"
    fi
  done
  for k in $OTHER_VARS; do v="$(eval "echo \"\${$k:-}\"")"; [ -n "$v" ] && setenv "$k" "$v"; done
  P_HTTPS="${AB_HOST_PORT_EDGE_HTTPS:-8443}"; P_API="${AB_HOST_PORT_API:-4000}"; P_DASH="${AB_HOST_PORT_DASHBOARD:-3000}"
  setenv AB_PUBLIC_BASE_URL "https://localhost:$P_HTTPS"
  setenv AB_API_URL "http://localhost:$P_API"
  setenv AB_ALLOWED_ORIGINS "http://localhost:$P_DASH,http://127.0.0.1:$P_DASH"
  setenv AB_REDIS_URL "redis://localhost:${AB_HOST_PORT_REDIS:-6379}/0"
  setenv AB_DATABASE_URL "postgres://antibot:antibot@localhost:${AB_HOST_PORT_POSTGRES:-5432}/antibot"
  setenv AB_CLICKHOUSE_URL "http://localhost:${AB_HOST_PORT_CLICKHOUSE_HTTP:-8123}"
  setenv AB_NATS_URL "nats://localhost:${AB_HOST_PORT_NATS:-4222}"
  echo "created .env with fresh random dev keys"
else
  echo ".env exists, keeping it"
  # M2 keys added after the .env was created: append only the missing ones (existing values are never changed)
  if [ -z "$(envval AB_FP_HASH_KEY || true)" ]; then setenv AB_FP_HASH_KEY "$(rnd 24)"; echo "added AB_FP_HASH_KEY to .env"; fi
  grep -q '^AB_RTT_ENABLED=' .env || setenv AB_RTT_ENABLED 0
  grep -q '^AB_EDGE_STUN_ADDR=' .env || setenv AB_EDGE_STUN_ADDR :3478
  grep -q '^AB_HOST_PORT_EDGE_STUN=' .env || setenv AB_HOST_PORT_EDGE_STUN 3478
  # M3 keys (non-secret dev defaults, same values as .env.example): append only the missing ones
  for kv in $M3_ENV; do k="${kv%%=*}"; grep -q "^$k=" .env || setenv "$k" "${kv#*=}"; done
  for kv in $M4_ENV; do k="${kv%%=*}"; grep -q "^$k=" .env || setenv "$k" "${kv#*=}"; done
  if [ -z "$(envval AB_CAPTCHA_KEY || true)" ]; then setenv AB_CAPTCHA_KEY "$(rnd 24)"; echo "added AB_CAPTCHA_KEY to .env"; fi
  grep -q '^AB_ESCALATE_INTERACTIVE=' .env || setenv AB_ESCALATE_INTERACTIVE 1
  grep -q '^AB_POOL_KEY=' .env || { setenv AB_POOL_KEY "$(rnd 24)"; echo "added AB_POOL_KEY to .env"; }
  for kv in $PORT_VARS; do
    k="${kv%%=*}"; v="$(eval "echo \"\${$k:-}\"")"
    cur="$(envval "$k" || true)"
    [ -n "$v" ] && [ "$v" != "${cur:-$v}" ] && warn "$k=$v in the shell is ignored: .env has $k=$cur (edit .env to change it)"
  done
  true
fi
# make .env the single source of truth for this script and for every docker compose call below
set -a; . ./.env; set +a
PROJECT="$(port COMPOSE_PROJECT_NAME antibot)"
export COMPOSE_PROJECT_NAME="$PROJECT"

P_EDGE_HTTPS="$(port AB_HOST_PORT_EDGE_HTTPS 8443)"; P_EDGE_HTTP="$(port AB_HOST_PORT_EDGE_HTTP 8088)"
P_METRICS="$(port AB_HOST_PORT_EDGE_METRICS 9100)"; P_API="$(port AB_HOST_PORT_API 4000)"
P_DASH="$(port AB_HOST_PORT_DASHBOARD 3000)"

# ---------------------------------------------------------------- 0b. preflight (host ports)
if [ "$PREFLIGHT" = 1 ]; then
  if [ -n "$(docker compose ps -q 2>/dev/null || true)" ]; then
    echo "preflight: compose project '$PROJECT' already has containers; skipping the free-port check"
  else
    busy=0; seen=" "
    for kv in $PORT_VARS; do
      k="${kv%%=*}"; d="${kv#*=}"; p="$(port "$k" "$d")"
      case "$seen" in *" $p "*) echo "error: port $p is configured twice (check $k and the other AB_HOST_PORT_* in .env)" >&2; busy=1 ;; esac
      seen="$seen$p "
      case "$k" in AB_HOST_PORT_EDGE_HTTPS|AB_HOST_PORT_EDGE_HTTP) bind="$(port AB_PUBLIC_BIND 0.0.0.0)" ;; *) bind="$(port AB_PRIVATE_BIND 127.0.0.1)" ;; esac
      probe="$bind"; [ "$probe" = "0.0.0.0" ] && probe=127.0.0.1
      if (exec 3<>"/dev/tcp/$probe/$p") 2>/dev/null; then
        echo "error: host port $p is already in use (set $k in .env to another port, then re-run)" >&2; busy=1
      fi
    done
    [ "$busy" = 0 ] || exit 1
  fi
fi

# ---------------------------------------------------------------- 2. certs + data
certlog="$(mktemp "${TMPDIR:-/tmp}/ab-certs.XXXXXX")"
bash scripts/dev-certs.sh >"$certlog" 2>&1 || { cat "$certlog"; rm -f "$certlog"; exit 1; }
head -1 "$certlog"; rm -f "$certlog"
if [ "$SKIPDATA" = 0 ]; then
  if ls data/*.mmdb >/dev/null 2>&1 && [ -d data/feeds ] && [ -n "$(ls -A data/feeds 2>/dev/null)" ]; then
    echo "data/ already populated, skipping download (run scripts/fetch-data.sh to refresh)"
  else
    bash scripts/fetch-data.sh || echo "warning: some datasets failed to download; the edge works offline with bundled seed lists" >&2
  fi
fi
mkdir -p data

# ---------------------------------------------------------------- 2b. upgrade of an existing stack (M1/M2 -> current)
# Stacks created by older compose files have containers with fixed legacy names (antibot-postgres, ...) instead of
# <project>-<service>-<n>. `docker compose up` recreates such containers in place (named volumes are kept), but Redis
# runs without persistence: write its dataset to the redisdata volume first so the new container loads it.
legacy=""
for id in $(docker compose ps -a -q 2>/dev/null || true); do
  cname="$(docker inspect --format '{{.Name}}' "$id" 2>/dev/null | sed 's#^/##')"
  csvc="$(docker inspect --format '{{index .Config.Labels "com.docker.compose.service"}}' "$id" 2>/dev/null)"
  case "$cname" in "$PROJECT-$csvc-"[0-9]*) ;; *) legacy="$legacy $cname" ;; esac
done
if [ -n "$legacy" ]; then
  echo "NOTICE: legacy container names found ($(echo $legacy | tr ' ' ',')): they will be recreated in place under the current names; data volumes are kept (Redis data is saved first)."
fi
if [ -n "$(docker compose ps -q redis 2>/dev/null || true)" ]; then
  docker compose exec -T redis redis-cli SAVE >/dev/null 2>&1 && echo "saved the Redis dataset before (re)creating containers" || true
fi

# ---------------------------------------------------------------- 2c. ClickHouse migration of an existing stack (one-shot, ingest stopped)
# shellcheck source=scripts/lib/ch-migrate-step.sh
. scripts/lib/ch-migrate-step.sh
ch_migrate_step

# ---------------------------------------------------------------- 3. stack
# Recreating containers that publish the same host ports can race with the previous container's port release
# (Docker Desktop: "bind: Only one usage of each socket address"); `up -d` is idempotent, so retry a few times.
up_ok=0
for attempt in 1 2 3; do
  # shellcheck disable=SC2086  # $BUILD is empty or a single flag
  if docker compose up -d $BUILD; then up_ok=1; break; fi
  [ "$attempt" = 3 ] || { echo "docker compose up failed (attempt $attempt/3); retrying in 8 s..." >&2; sleep 8; BUILD=""; }
done
[ "$up_ok" = 1 ] || die "docker compose up failed 3 times (see the messages above)"
echo "waiting for services to become healthy..."
bad=""
for _ in $(seq 1 90); do
  # unhealthy = not running, or has a healthcheck that does not report healthy (services without one, e.g. the
  # observability profile, have an empty Health and only need to be running)
  bad="$(docker compose ps --format '{{.Name}}|{{.State}}|{{.Health}}' | awk -F'|' '$2!="running" || ($3!="" && $3!="healthy"){print $1" "$2" "$3}' || true)"
  [ -z "$bad" ] && break
  sleep 3
done
if [ -n "$bad" ]; then echo "services not healthy:"; echo "$bad"; docker compose ps; exit 1; fi
# the pre-upgrade Redis snapshot has been loaded; drop it so a later restart cannot resurrect stale keys
docker compose exec -T redis rm -f /data/dump.rdb >/dev/null 2>&1 || true

# ---------------------------------------------------------------- 4. seed
# Runs inside the api container (compiled scripts in the image): no Node or npm needed on the host.
docker compose exec -T api docker-entrypoint.sh seed

if [ "$DEMO" = 1 ]; then
  org="$(docker compose exec -T postgres psql -U antibot -d antibot -Atc "select org_id from links order by created_at limit 1" | tr -d '\r')"
  links="$(docker compose exec -T postgres psql -U antibot -d antibot -Atc "select string_agg(id::text, ',') from links where org_id='$org'" | tr -d '\r')"
  if [ -n "$org" ] && [ -n "$links" ]; then
    docker compose exec -T api docker-entrypoint.sh seed-events --org "$org" --links "$links" --days 7 --per-day 2000
  else
    echo "warning: could not determine demo org/links for demo traffic" >&2
  fi
fi

cat <<MSG

ANTIBOT is up (compose project: $PROJECT).
  NOTE: dev mode (AB_ENV=$(port AB_ENV dev), AB_DEV_TRUST_TEST_HEADERS=$(port AB_DEV_TRUST_TEST_HEADERS 1)): any client can spoof its IP via X-AB-Test-Client-IP. Local use only; see .env.example before exposing it.
  Dashboard   http://localhost:$P_DASH        login: demo@antibot.local / (AB_SEED_PASSWORD in .env: $(envval AB_SEED_PASSWORD))
  API docs    http://localhost:$P_API/docs
  Short link  https://localhost:$P_EDGE_HTTPS/demo-balanced   (curl --cacert data/certs/ca.pem -i https://localhost:$P_EDGE_HTTPS/demo-balanced)
  Edge HTTP   http://localhost:$P_EDGE_HTTP/healthz
  Metrics     http://localhost:$P_METRICS/metrics
To change a port, edit the AB_HOST_PORT_* lines in .env and run: docker compose up -d

Trust the dev CA (data/certs/ca.pem) so browsers accept https://localhost:$P_EDGE_HTTPS:
  Windows : certutil -user -addstore Root data\\certs\\ca.pem      (remove: certutil -user -delstore Root "ANTIBOT Dev Local CA")
  macOS   : sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain data/certs/ca.pem
            (remove: sudo security delete-certificate -c "ANTIBOT Dev Local CA")
  Linux   : sudo cp data/certs/ca.pem /usr/local/share/ca-certificates/antibot-dev.crt && sudo update-ca-certificates
            (remove: delete that file and re-run update-ca-certificates; Firefox/Chrome NSS: import via the browser settings)
MSG
