#!/usr/bin/env bash
# One-command "matrix prep" before a harness matrix (m2-report 12 item 2, T-041): clears the harness-scoped Redis state, makes sure the edge
# has the dev hooks the harness needs and prints the SPKI pin of the edge certificate.
#   scripts/matrix-prep.sh [--dry-run] [--env-file FILE] [--no-restart] [--allow-live]
#
# Safety:
#  - refuses unless the target stack's AB_ENV is `dev` (read from the env file, the shell does not override it);
#  - refuses the compose project `antibot` (the long-running dev stack) unless --allow-live is given;
#  - only these key patterns are touched, key by key via SCAN (never FLUSHDB/FLUSHALL):
#      ab:ip:flag*  ab:hp:*  ab:decoy:d:*  ab:nav:*  ab:kh:*  ab:cid:seen:*
#    each key is printed before it is deleted; --dry-run only lists them.
#  - dev hooks set in the env file: AB_DEV_TRUST_TEST_HEADERS=1, AB_DEV_DEBUG=1 (never changes any other line); the edge is recreated
#    (compose `up -d --no-deps edge`) only when one of them changed and --no-restart is not given.
# The Redis of the stack is reached through `docker compose exec redis redis-cli` of the stack's own compose project (database 0, the one
# the edge uses); no host redis-cli is needed. Prints the base64 SHA-256 SPKI pin of data/certs/edge.pem (Chromium
# --ignore-certificate-errors-spki-list value; nothing is added to any certificate store).
set -euo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'

DRY=0; ENVFILE=".env"; RESTART=1; LIVE=0
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY=1 ;;
    --env-file) ENVFILE="${2:?--env-file needs a path}"; shift ;;
    --no-restart) RESTART=0 ;;
    --allow-live) LIVE=1 ;;
    -h|--help) sed -n '2,17p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done
[ -s "$ENVFILE" ] || { echo "error: $ENVFILE missing or empty" >&2; exit 1; }
getenvf() { { grep -E "^$1=" "$ENVFILE" || true; } | tail -1 | cut -d= -f2- | tr -d '\r'; }

ABENV="$(getenvf AB_ENV)"
if [ "${ABENV:-}" != "dev" ]; then
  echo "refused: AB_ENV is '${ABENV:-<unset>}' in $ENVFILE (matrix prep only runs against AB_ENV=dev)" >&2
  exit 3
fi
PROJECT="$(getenvf COMPOSE_PROJECT_NAME)"; PROJECT="${PROJECT:-antibot}"
if [ "$PROJECT" = "antibot" ] && [ "$LIVE" != 1 ]; then
  echo "refused: the target is the compose project 'antibot' (the long-running dev stack); pass --allow-live to confirm" >&2
  exit 3
fi
export COMPOSE_PROJECT_NAME="$PROJECT"
dc() { docker compose --env-file "$ENVFILE" -p "$PROJECT" "$@"; }
echo "matrix-prep: project=$PROJECT env-file=$ENVFILE AB_ENV=dev dry-run=$DRY"
dc ps -q redis | grep -q . || { echo "error: no running redis container in project $PROJECT" >&2; exit 1; }
rcli() { dc exec -T redis redis-cli "$@" | tr -d '\r'; }

# --- 1. harness-scoped Redis state, key by key
total=0
for pat in 'ab:ip:flag*' 'ab:hp:*' 'ab:decoy:d:*' 'ab:nav:*' 'ab:kh:*' 'ab:cid:seen:*'; do
  n=0
  while IFS= read -r key; do
    [ -n "$key" ] || continue
    n=$((n + 1))
    if [ "$DRY" = 1 ]; then echo "  would delete $key"; else echo "  delete $key"; rcli DEL "$key" >/dev/null; fi
  done < <(rcli --scan --pattern "$pat")
  echo "pattern $pat: $n key(s)"
  total=$((total + n))
done
echo "harness state: $total key(s) $([ "$DRY" = 1 ] && echo listed || echo deleted)"

# --- 2. dev hooks the harness needs
setenvf() { # KEY VALUE: replace or append in the env file (no sed -i: GNU/BSD differ)
  local tmp; tmp="$(mktemp "${ENVFILE}.XXXXXX")"
  awk -v k="$1" -v v="$2" 'BEGIN{FS=OFS="="; d=0} $1==k{print k"="v; d=1; next} {print} END{if(!d) print k"="v}' "$ENVFILE" >"$tmp" && mv "$tmp" "$ENVFILE"
}
changed=0
for kv in AB_DEV_TRUST_TEST_HEADERS=1 AB_DEV_DEBUG=1; do
  k="${kv%%=*}"; v="${kv#*=}"
  if [ "$(getenvf "$k")" = "$v" ]; then echo "dev hook $k=$v already set"; continue; fi
  if [ "$DRY" = 1 ]; then echo "would set $k=$v in $ENVFILE"; else setenvf "$k" "$v"; echo "set $k=$v in $ENVFILE"; fi
  changed=1
done
if [ "$changed" = 1 ] && [ "$DRY" = 0 ]; then
  if [ "$RESTART" = 1 ]; then echo "recreating the edge to pick the dev hooks up..."; dc up -d --no-deps edge >/dev/null; else echo "note: --no-restart: recreate the edge yourself for the hooks to take effect"; fi
fi

# --- 3. SPKI pin of the edge certificate
cert="data/certs/edge.pem"; [ -n "$(getenvf AB_EDGE_CERT)" ] && cert="data/certs/$(getenvf AB_EDGE_CERT).pem"
if [ -s "$cert" ] && command -v openssl >/dev/null 2>&1; then
  pin="$(openssl x509 -in "$cert" -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | openssl base64 -A)"
  echo "SPKI pin ($cert): $pin"
  echo "  chromium flag: --ignore-certificate-errors-spki-list=$pin"
else
  echo "warning: cannot compute the SPKI pin ($cert missing or no openssl)" >&2
fi
