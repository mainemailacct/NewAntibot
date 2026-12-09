#!/usr/bin/env bash
# T-051: ACME on-demand TLS end-to-end test against Pebble (never a public CA).
#
# Starts Pebble + pebble-challtestsrv on the isolated Docker network ab_t051_acme (containers ab-t051-*),
# cross-compiles the Go test, runs it in a container on that network (so the CA can reach the edge's
# challenge listeners without touching the host firewall), prints Pebble's issuance log summary and removes
# everything it created. Redis: the shared dev Redis, database 15 only (flushed by the test).
#
# Usage: testing/acme/run.sh            (Docker Desktop, Redis on localhost:6379)
set -euo pipefail
cd "$(dirname "$0")/../.."
ROOT=$PWD
NET=ab_t051_acme
PEBBLE=ab-t051-pebble
CHALL=ab-t051-challtestsrv
RUNNER=ab-t051-e2e
WORK="$ROOT/testing/acme/.work"; rm -rf "$WORK"; mkdir -p "$WORK"
export MSYS_NO_PATHCONV=1
# Windows-native spelling of the work dir for docker/go (Git Bash path conversion is off)
WORK_NATIVE="$(cd "$WORK" && (pwd -W 2>/dev/null || pwd))"

cleanup() {
  docker rm -f "$RUNNER" "$PEBBLE" "$CHALL" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT
cleanup_stale() { docker rm -f "$RUNNER" "$PEBBLE" "$CHALL" ab-t051-extract >/dev/null 2>&1 || true; docker network rm "$NET" >/dev/null 2>&1 || true; }
cleanup_stale

PEBBLE_IMG=ghcr.io/letsencrypt/pebble:latest
CHALL_IMG=ghcr.io/letsencrypt/pebble-challtestsrv:latest
docker image inspect "$PEBBLE_IMG" >/dev/null 2>&1 || docker pull "$PEBBLE_IMG"
docker image inspect "$CHALL_IMG" >/dev/null 2>&1 || docker pull "$CHALL_IMG"

docker network create "$NET" >/dev/null
# challtestsrv: DNS only (management :8055, DNS :8053); its own challenge servers are disabled.
docker run -d --name "$CHALL" --network "$NET" --network-alias challtestsrv "$CHALL_IMG" \
  -http01 "" -https01 "" -tlsalpn01 "" -doh "" -defaultIPv6 "" -defaultIPv4 "" >/dev/null
# Pebble: no random nonce rejection, no validation sleeps; validates HTTP-01 on 5002 and TLS-ALPN-01 on 5001.
docker run -d --name "$PEBBLE" --network "$NET" --network-alias pebble \
  -e PEBBLE_VA_NOSLEEP=1 -e PEBBLE_WFE_NONCEREJECT=0 "$PEBBLE_IMG" \
  -config /test/config/pebble-config.json -dnsserver "$CHALL:8053" >/dev/null

docker create --name ab-t051-extract "$PEBBLE_IMG" >/dev/null
docker cp ab-t051-extract:/test/certs/pebble.minica.pem "$WORK_NATIVE/pebble.minica.pem"
docker rm ab-t051-extract >/dev/null

echo "building linux test binary..."
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go test -c -o "$WORK_NATIVE/acme.test" ./edge/internal/acme/

# wait for Pebble's directory
for i in $(seq 1 30); do
  if docker run --rm --network "$NET" curlimages/curl:latest -s --cacert /dev/null -k -o /dev/null -w '%{http_code}' https://pebble:14000/dir 2>/dev/null | grep -q 200; then break; fi
  sleep 1
done

WORK_MOUNT="$WORK_NATIVE"
set +e
docker run --rm --name "$RUNNER" --network "$NET" -v "$WORK_MOUNT:/t:ro" \
  -e AB_ACME_PEBBLE=1 \
  -e AB_ACME_PEBBLE_REDIS="${AB_ACME_PEBBLE_REDIS:-redis://host.docker.internal:6379/15}" \
  alpine:3.20 /t/acme.test -test.run 'TestPebbleE2E' -test.v -test.timeout 8m
RC=$?
set -e

echo "---- Pebble issuance log ----"
LOG="$(docker logs "$PEBBLE" 2>&1 || true)"
ISSUED="$(printf '%s\n' "$LOG" | grep -c 'Issued certificate serial' || true)"
printf '%s\n' "$LOG" | grep -E 'Issued certificate|Added|NewOrder|order' | grep -v 'WFE: ' | tail -20 || true
echo "Pebble 'Issued certificate' lines: $ISSUED (expected 1: e2e-one.test only)"
if printf '%s\n' "$LOG" | grep -q 'e2e-unv.test'; then echo "FAIL: the CA saw the unverified domain"; RC=1; fi
if [ "$ISSUED" != "1" ]; then echo "FAIL: expected exactly one issued certificate"; RC=1; fi
exit $RC
