#!/usr/bin/env bash
# Regenerate decision/fingerprint/tlsfp/testdata/ja4/ (148 JA4 test vectors) locally.
# The data is NOT part of the public repository: the pcaps and expected values come from
# https://github.com/FoxIO-LLC/ja4 (JA4 TLS-client: BSD-3-Clause; other parts and the sample pcaps are under the
# FoxIO License 1.1 / third-party terms). Fetching and using them is subject to FoxIO's terms; do not redistribute.
# Needs git and python (3). Without this data the JA4 vector tests are skipped, never failed.
set -euo pipefail
cd "$(dirname "$0")/.." || exit 1
PIN="a9fcfd2^"   # commit before the python reference implementation was removed
OUT="decision/fingerprint/tlsfp/testdata/ja4"
PY=""
for c in python3 python py; do if command -v "$c" >/dev/null 2>&1 && "$c" -c "import sys" >/dev/null 2>&1; then PY="$c"; break; fi; done
[ -n "$PY" ] || { echo "python is required" >&2; exit 1; }
tmp="$(mktemp -d "${TMPDIR:-/tmp}/ja4-src.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
git clone -q https://github.com/FoxIO-LLC/ja4.git "$tmp/ja4"
git -C "$tmp/ja4" checkout -q "$PIN"
mkdir -p "$OUT"
"$PY" decision/fingerprint/tlsfp/testdata/tools/extract_ja4_vectors.py "$tmp/ja4" "$OUT"
echo "wrote $(find "$OUT" -name '*.bin' | wc -l | tr -d ' ') ClientHello files to $OUT (FoxIO terms apply)"
