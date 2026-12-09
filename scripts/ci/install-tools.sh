#!/usr/bin/env bash
# Install the pinned CI helper binaries (linux, amd64/arm64) into a directory that is added to GITHUB_PATH.
#   scripts/ci/install-tools.sh <dir> <tool>...      tools: kubeconform kind actionlint
set -euo pipefail
dir="${1:?usage: install-tools.sh <dir> <tool>...}"; shift
mkdir -p "$dir"
case "$(uname -m)" in x86_64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; *) echo "unsupported arch" >&2; exit 1 ;; esac
KUBECONFORM_VERSION="${KUBECONFORM_VERSION:-v0.8.0}"
KIND_VERSION="${KIND_VERSION:-v0.33.0}"
ACTIONLINT_VERSION="${ACTIONLINT_VERSION:-1.7.12}"
for tool in "$@"; do
  case "$tool" in
    kubeconform)
      curl -fsSL "https://github.com/yannh/kubeconform/releases/download/$KUBECONFORM_VERSION/kubeconform-linux-$arch.tar.gz" | tar -xz -C "$dir" kubeconform ;;
    kind)
      curl -fsSL -o "$dir/kind" "https://github.com/kubernetes-sigs/kind/releases/download/$KIND_VERSION/kind-linux-$arch"; chmod +x "$dir/kind" ;;
    actionlint)
      curl -fsSL "https://github.com/rhysd/actionlint/releases/download/v$ACTIONLINT_VERSION/actionlint_${ACTIONLINT_VERSION}_linux_$arch.tar.gz" | tar -xz -C "$dir" actionlint ;;
    *) echo "unknown tool $tool" >&2; exit 1 ;;
  esac
done
[ -n "${GITHUB_PATH:-}" ] && echo "$dir" >> "$GITHUB_PATH"
exit 0
