#!/usr/bin/env bash
# Export a clean copy of the committed tree (HEAD) for publication.
#   scripts/export-release.sh <dest-dir>
# - refuses a non-empty destination and a dirty working tree (uncommitted/untracked changes)
# - `git archive HEAD | tar -x`: honours export-ignore in .gitattributes (docs/tasks/, docs/plan.md)
# - then scans the destination and FAILS (exit 1, and removes nothing) when it finds:
#     .env files (not .env.example), private keys / *-key.pem / *.pem keys, *.mmdb, node_modules,
#     .worktrees, .claude, absolute user paths (also JSON-escaped), this machine's name,
#     e-mail addresses outside example/local/invalid domains, well-known secret/token patterns
# - prints the file count and size.
# Works with GNU and BSD/macOS tools (no sed -i, grep -P, readlink -f).
set -euo pipefail
cd "$(dirname "$0")/.."

[ $# -eq 1 ] || { echo "usage: $0 <dest-dir>" >&2; exit 2; }
dest="$1"
if [ -e "$dest" ] && [ ! -d "$dest" ]; then echo "error: $dest exists and is not a directory" >&2; exit 1; fi
if [ -d "$dest" ] && [ -n "$(ls -A "$dest" 2>/dev/null)" ]; then echo "error: destination $dest is not empty" >&2; exit 1; fi
if [ -n "$(git status --porcelain)" ]; then
  echo "error: working tree is not clean; commit or stash first:" >&2
  git status --short >&2
  exit 1
fi
mkdir -p "$dest"
git archive HEAD | tar -x -C "$dest"
echo "exported $(git rev-parse --short HEAD) to $dest"

fail=0
report() { echo "LEAK: $*" >&2; fail=1; }

# 1. forbidden files and directories
while IFS= read -r f; do [ -n "$f" ] && report "forbidden file: ${f#"$dest"/}"; done < <(
  find "$dest" \( -name '.env' -o -name '.env.*' ! -name '.env.example' -o -name '*-key.pem' -o -name '*.mmdb' \
    -o -name 'id_rsa*' -o -name '*.p12' -o -name '*.pfx' \) -type f 2>/dev/null)
while IFS= read -r d; do [ -n "$d" ] && report "forbidden directory: ${d#"$dest"/}"; done < <(
  find "$dest" \( -name node_modules -o -name .worktrees -o -name .claude -o -name .git \) -type d -prune 2>/dev/null)

# 2. content patterns (text files only; package-lock.json is skipped for the e-mail scan)
scan() { # label, regex [, extra grep args]
  local label="$1" re="$2"; shift 2
  local hits
  hits="$(grep -rIlE "$@" -e "$re" "$dest" 2>/dev/null || true)"
  [ -z "$hits" ] || while IFS= read -r h; do report "$label in ${h#"$dest"/}"; done <<<"$hits"
}
scan "absolute user path" '[A-Za-z]:\\\\?Users\\\\?[A-Za-z0-9._ -]+|[A-Za-z]:/Users/[A-Za-z0-9._ -]+|/Users/[A-Za-z0-9._-]+/|/home/[a-z][a-z0-9_-]*/'
scan "private key" 'BEGIN ((RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY'
scan "secret/token pattern" 'AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|sk-[A-Za-z0-9]{32,}|xox[abprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}'
host="$(hostname 2>/dev/null || true)"
if [ -n "$host" ] && [ ${#host} -ge 4 ]; then scan "machine name '$host'" "$host" -i; fi
user="${USER:-${USERNAME:-}}"
case "$user" in ""|root|admin|Admin|user|runner) ;; *) scan "user name '$user' (as a word)" "(^|[^A-Za-z0-9_])$user([^A-Za-z0-9_]|\$)" -i ;; esac

emails="$(grep -rIhoE --exclude=package-lock.json '[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}' "$dest" 2>/dev/null | sort -u || true)"
while IFS= read -r m; do
  [ -z "$m" ] && continue
  m="$(printf %s "$m" | tr A-Z a-z)"
  case "$m" in
    *@example.com|*@example.org|*@example.net|*@*.example.com|*@*.example|*@*.internal|*@*.invalid|*@*.local|*@*.test|noreply@*) ;;
    *) report "e-mail address $m" ;;
  esac
done <<<"$emails"

# real-looking dotenv assignments (dev values from .env.example are fine)
if [ -f "$dest/.env.example" ]; then
  while IFS= read -r line; do
    case "$line" in *"dev-only"*|*"dev-seed"*|*"antibot"*) ;; *) report ".env.example secret-looking value: $line" ;; esac
  done < <(grep -E '^(AB_[A-Z_]*(KEY|SECRET|PASSWORD|TOKEN))=.+' "$dest/.env.example" | grep -v -e 'AB_GSB_API_KEY=$' -e '.pem$' || true)
fi

if [ "$fail" != 0 ]; then
  echo "export aborted: leak scan failed (destination left in place for inspection: $dest)" >&2
  exit 1
fi
files="$(find "$dest" -type f | wc -l | tr -d ' ')"
size="$(du -sk "$dest" | awk '{print $1}')"
echo "leak scan passed: $files files, $((size / 1024)) MB ($size KB) in $dest"
