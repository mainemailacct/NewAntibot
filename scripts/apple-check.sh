#!/usr/bin/env bash
# Prepare + run the real-device (iPhone / iPad / Mac Safari) check on the LAN.
#   scripts/apple-check.sh prepare [LAN_IP]   LAN cert + edge on the LAN cert + AB_DEFAULT_HOSTS (restarts only the edge)
#   scripts/apple-check.sh run [LAN_IP]       harness --manual: prints 3 links (strict / balanced / permissive)
#   scripts/apple-check.sh capture [LAN_IP]   ClientHello + HTTP/2 frame capture servers (ports 9443 / 9444)
#   scripts/apple-check.sh revert             edge back to the localhost cert (AB_DEFAULT_HOSTS untouched, harmless)
# LAN_IP defaults to the first private IPv4 of the Wi-Fi/Ethernet adapter (Windows ipconfig, macOS en0/en1, Linux hostname -I).
# Windows firewall (run once, elevated, NOT done by this script): see docs/reports/m1/apple-check.md.
set -euo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'
cmd="${1:-}"; ip="${2:-}"
[ -s .env ] || { echo ".env missing: run scripts/bootstrap.sh first" >&2; exit 1; }
set -a; . ./.env; set +a
P_HTTPS="${AB_HOST_PORT_EDGE_HTTPS:-8443}"
if [ -z "$ip" ] && [ "$cmd" != "revert" ]; then
  ip="$(ipconfig 2>/dev/null | tr -d '\r' | awk '/Wi-Fi:|Ethernet adapter Ethernet/{f=1} f&&/IPv4/{print $NF; exit}')" || ip=""
  [ -n "$ip" ] || ip="$(ipconfig getifaddr en0 2>/dev/null || ipconfig getifaddr en1 2>/dev/null || true)"
  [ -n "$ip" ] || ip="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
  [ -n "$ip" ] || { echo "cannot detect the LAN IP, pass it as 2nd argument" >&2; exit 2; }
fi
case "$cmd" in
  prepare)
    bash scripts/dev-certs.sh --lan "$ip"
    if grep -q '^AB_DEFAULT_HOSTS=' .env; then
      case ",${AB_DEFAULT_HOSTS:-}," in
        *",$ip,"*) ;;
        *) tmp="$(mktemp ".env.XXXXXX")"   # no `sed -i`: GNU and BSD differ
           awk -v ip="$ip" '/^AB_DEFAULT_HOSTS=/{print $0 "," ip; next} {print}' .env >"$tmp" && mv "$tmp" .env ;;
      esac
    else
      echo "AB_DEFAULT_HOSTS=localhost,127.0.0.1,$ip" >> .env
    fi
    AB_EDGE_CERT=edge-lan docker compose up -d --force-recreate --no-deps edge
    echo "edge now serves data/certs/edge-lan.pem for $ip; waiting for health..."
    for _ in $(seq 1 30); do
      [ "$(docker compose ps --format '{{.Health}}' edge)" = healthy ] && break; sleep 2
    done
    curl -s --ssl-no-revoke --cacert data/certs/ca.pem -o /dev/null -w "https://$ip:$P_HTTPS/ -> HTTP %{http_code}\n" "https://$ip:$P_HTTPS/x"
    ;;
  run)
    exec npm run matrix -w testing/harness -- --manual --profiles human-manual --edge "https://$ip:$P_HTTPS" \
      --redis "redis://localhost:${AB_HOST_PORT_REDIS:-6379}/0" --outcome-host 0.0.0.0 --outcome-public-host "$ip" --skip-whitelist --timeout 1200000
    ;;
  capture)
    echo "ClientHello capture:  https://$ip:9443/<label>   (e.g. iphone-safari)  -> decision/fingerprint/tlsfp/testdata/captures/<label>.bin"
    echo "HTTP/2 frame capture: https://$ip:9444/<label>                           -> decision/fingerprint/h2fp/testdata/captures/<label>.json"
    (cd decision/fingerprint/tlsfp && go run internal/capturetool/main.go -out testdata/captures -port 9443) &
    (cd decision/fingerprint/h2fp && go run ./cmd/h2capture -out testdata/captures -addr 0.0.0.0:9444) &
    wait
    ;;
  revert)
    docker compose up -d --force-recreate --no-deps edge
    ;;
  *) sed -n 2,8p "$0"; exit 2 ;;
esac
