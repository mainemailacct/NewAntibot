#!/usr/bin/env bash
# Generate a local dev CA and a leaf certificate for the edge into data/certs/.
#   data/certs/ca.pem        CA certificate (trust this in your OS/browser)
#   data/certs/ca-key.pem    CA private key (dev only, never commit)
#   data/certs/edge.pem      leaf certificate
#   data/certs/edge-key.pem  leaf private key
# Leaf SANs: localhost, *.localhost, ab.localhost, 127.0.0.1, ::1
# LAN certificate (for phones / other devices on the same network):
#   scripts/dev-certs.sh --lan 192.168.1.50 [more IPs/hostnames ...]
#   -> data/certs/edge-lan.pem + edge-lan-key.pem (same CA, the usual SANs plus the given IPs/names).
#   Start the edge with it: AB_EDGE_CERT=edge-lan docker compose up -d edge   (default stays edge.pem)
# Idempotent: existing certs are kept while the leaf is valid for > 30 more days
# and still carries the expected SANs. Use --force to regenerate.
set -euo pipefail

# Git Bash on Windows rewrites arguments that look like paths ("/CN=..."); we avoid -subj anyway.
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${AB_CERT_DIR:-$ROOT/data/certs}"
FORCE=0
LAN=()
if [ "${1:-}" = "--lan" ]; then shift; LAN=("$@"); [ ${#LAN[@]} -gt 0 ] || { echo "--lan needs at least one IP or hostname" >&2; exit 2; }; fi
[ "${1:-}" = "--force" ] && FORCE=1

command -v openssl >/dev/null || { echo "openssl not found" >&2; exit 1; }
mkdir -p "$OUT"
cd "$OUT"

leaf_ok() {
  [ -s edge.pem ] && [ -s edge-key.pem ] && [ -s ca.pem ] || return 1
  openssl x509 -in edge.pem -noout -checkend $((30 * 86400)) >/dev/null 2>&1 || return 1
  openssl x509 -in ca.pem -noout -checkend $((30 * 86400)) >/dev/null 2>&1 || return 1
  local sans
  # -text (not -ext, which LibreSSL on macOS lacks); the SAN entries are printed as "DNS:..., IP Address:..."
  sans="$(openssl x509 -in edge.pem -noout -text 2>/dev/null)" || return 1
  for want in "DNS:localhost" "DNS:*.localhost" "DNS:ab.localhost" "IP Address:127.0.0.1" "IP Address:0:0:0:0:0:0:0:1"; do
    case "$sans" in *"$want"*) ;; *) return 1 ;; esac
  done
  openssl verify -CAfile ca.pem edge.pem >/dev/null 2>&1
}

if [ ${#LAN[@]} -gt 0 ]; then
  cd "$OUT"
  [ -s ca.pem ] && [ -s ca-key.pem ] || { echo "run scripts/dev-certs.sh first (CA missing)" >&2; exit 1; }
  TMP=".tmp.$$"; mkdir -p "$TMP"; trap 'rm -rf "$TMP"' EXIT
  { cat <<CNF
[req]
distinguished_name = dn
prompt = no
[dn]
O = ANTIBOT Dev
CN = localhost
[v3_leaf]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = @alt
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
[alt]
DNS.1 = localhost
DNS.2 = *.localhost
DNS.3 = ab.localhost
IP.1 = 127.0.0.1
IP.2 = ::1
CNF
  i=2; j=3
  for h in "${LAN[@]}"; do
    if [[ "$h" =~ ^[0-9.]+$ || "$h" == *:* ]]; then echo "IP.$((++i)) = $h"; else echo "DNS.$((++j)) = $h"; fi
  done; } >"$TMP/lan.cnf"
  openssl ecparam -name prime256v1 -genkey -noout -out edge-lan-key.pem
  openssl req -new -key edge-lan-key.pem -config "$TMP/lan.cnf" -out "$TMP/lan.csr"
  openssl x509 -req -in "$TMP/lan.csr" -CA ca.pem -CAkey ca-key.pem -CAcreateserial -days 397 -sha256 -extfile "$TMP/lan.cnf" -extensions v3_leaf -out edge-lan.pem 2>/dev/null
  rm -f ca.srl
  chmod 600 edge-lan-key.pem 2>/dev/null || true
  openssl verify -CAfile ca.pem edge-lan.pem
  echo "generated $OUT/edge-lan.pem for: ${LAN[*]}"
  exit 0
fi

if [ "$FORCE" = 0 ] && leaf_ok; then
  echo "dev certs already present and valid in $OUT"
else
  # Scratch dir inside $OUT, referenced by relative path: a native-Windows openssl
  # cannot open MSYS paths such as /tmp/...
  TMP=".tmp.$$"
  mkdir -p "$TMP"
  trap 'rm -rf "$TMP"' EXIT

  # CA (10 years)
  if [ "$FORCE" = 1 ] || [ ! -s ca.pem ] || [ ! -s ca-key.pem ] || ! openssl x509 -in ca.pem -noout -checkend $((60 * 86400)) >/dev/null 2>&1; then
    cat >"$TMP/ca.cnf" <<CNF
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no
[dn]
O = ANTIBOT Dev
CN = ANTIBOT Dev Local CA
[v3_ca]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
CNF
    openssl ecparam -name prime256v1 -genkey -noout -out ca-key.pem
    openssl req -x509 -new -key ca-key.pem -sha256 -days 3650 -config "$TMP/ca.cnf" -out ca.pem
  fi

  # Leaf (397 days: within browser limits)
  cat >"$TMP/leaf.cnf" <<CNF
[req]
distinguished_name = dn
req_extensions = v3_req
prompt = no
[dn]
O = ANTIBOT Dev
CN = localhost
[v3_req]
subjectAltName = @alt
[v3_leaf]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = @alt
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
[alt]
DNS.1 = localhost
DNS.2 = *.localhost
DNS.3 = ab.localhost
IP.1 = 127.0.0.1
IP.2 = ::1
CNF
  openssl ecparam -name prime256v1 -genkey -noout -out edge-key.pem
  openssl req -new -key edge-key.pem -config "$TMP/leaf.cnf" -out "$TMP/edge.csr"
  openssl x509 -req -in "$TMP/edge.csr" -CA ca.pem -CAkey ca-key.pem -CAcreateserial \
    -days 397 -sha256 -extfile "$TMP/leaf.cnf" -extensions v3_leaf -out edge.pem 2>/dev/null
  rm -f ca.srl
  # the edge container runs as non-root and mounts this directory read-only, so the leaf key must be world-readable;
  # the CA key stays private. (Dev certificates only: use a real certificate in production.)
  chmod 600 ca-key.pem 2>/dev/null || true
  chmod 644 edge-key.pem 2>/dev/null || true
  openssl verify -CAfile ca.pem edge.pem
  echo "generated dev certs in $OUT"
fi

WINCA="$(cd "$OUT" && (cygpath -w "$PWD/ca.pem" 2>/dev/null || echo "$PWD/ca.pem"))"
cat <<MSG

Files: $OUT/{ca.pem,edge.pem,edge-key.pem}
Env:   AB_EDGE_TLS_CERT=$OUT/edge.pem  AB_EDGE_TLS_KEY=$OUT/edge-key.pem

Trust the CA on Windows (current user, no admin needed; Chrome/Edge pick it up):
  certutil -user -addstore Root data\certs\ca.pem        ($WINCA)
Remove it later:
  certutil -user -delstore Root "ANTIBOT Dev Local CA"
(Firefox keeps its own store: Settings > Privacy > Certificates > Import ca.pem, or
 about:config security.enterprise_roots.enabled=true.)
MSG
