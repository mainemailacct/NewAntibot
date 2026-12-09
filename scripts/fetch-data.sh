#!/usr/bin/env bash
# Download local-dev datasets into $AB_DATA_DIR (default ./data):
#   - DB-IP Lite country/city/ASN mmdb (CC-BY-4.0, current month, gunzipped)
#   - IP feeds into $AB_DATA_DIR/feeds/<name>.txt|json (+ <name>.meta.json) in
#     exactly the layout decision/ipintel reads (keep the table below in sync
#     with ipintel.Feeds in decision/ipintel/feeds.go).
# Usage: scripts/fetch-data.sh [--no-city] [--no-feeds] [--no-dbip]
# Works in Git Bash / Linux / macOS (needs bash, curl, gzip). Never committed:
# data/ is gitignored. Downloaded files are untrusted data and only ever parsed.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

DATA_DIR="${AB_DATA_DIR:-./data}"
FEED_DIR="$DATA_DIR/feeds"
WITH_CITY=1; WITH_FEEDS=1; WITH_DBIP=1
for a in "$@"; do
  case "$a" in
    --no-city) WITH_CITY=0 ;;
    --no-feeds) WITH_FEEDS=0 ;;
    --no-dbip) WITH_DBIP=0 ;;
    -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
    *) echo "unknown option: $a" >&2; exit 2 ;;
  esac
done
mkdir -p "$DATA_DIR" "$FEED_DIR"
UA="antibot-fetch-data/1"
fail=0

now() { date -u +%Y-%m-%dT%H:%M:%SZ; }

# fetch_dbip <kind> <out-name>: tries the current month, then the previous one.
fetch_dbip() {
  local kind="$1" out="$2" ym prev
  ym="$(date -u +%Y-%m)"
  prev="$(date -u -d "$(date -u +%Y-%m-01) -1 day" +%Y-%m 2>/dev/null || date -u -v-1m +%Y-%m 2>/dev/null || true)"
  for m in "$ym" $prev; do
    local url="https://download.db-ip.com/free/dbip-${kind}-lite-${m}.mmdb.gz" tmp="$DATA_DIR/.${out}.gz.tmp"
    if curl -fsSL --retry 2 --connect-timeout 20 -A "$UA" -o "$tmp" "$url" && gzip -t "$tmp" 2>/dev/null; then
      gzip -dc "$tmp" > "$DATA_DIR/.${out}.tmp" && mv -f "$DATA_DIR/.${out}.tmp" "$DATA_DIR/$out" \
        && echo "ok   $out ($m, $(wc -c < "$DATA_DIR/$out") bytes)"
      rm -f "$tmp"
      return 0
    fi
    rm -f "$tmp"
  done
  echo "FAIL $out (no ${kind} lite database for $ym)" >&2
  return 1
}

# fetch_feed <name> <ext> <url>
fetch_feed() {
  local name="$1" ext="$2" url="$3" tmp="$FEED_DIR/.$1.tmp" hdr="$FEED_DIR/.$1.hdr"
  if curl -fsSL --retry 2 --connect-timeout 20 --max-time 180 -A "$UA" -D "$hdr" -o "$tmp" "$url" && [ -s "$tmp" ]; then
    mv -f "$tmp" "$FEED_DIR/$name.$ext"
    local etag bytes
    etag="$(grep -i '^etag:' "$hdr" | tail -1 | tr -d '\r')"
    etag="${etag#*: }"
    etag="${etag//\"/\\\"}"
    bytes="$(wc -c < "$FEED_DIR/$name.$ext" | tr -d ' ')"
    printf '{"fetchedAt":"%s","etag":"%s","url":"%s","bytes":%s}\n' "$(now)" "$etag" "$url" "$bytes" > "$FEED_DIR/$name.meta.json"
    rm -f "$hdr"
    echo "ok   feeds/$name.$ext ($bytes bytes)"
  else
    rm -f "$tmp" "$hdr"
    echo "FAIL feeds/$name.$ext <- $url (keeping any existing copy)" >&2
    return 1
  fi
}

if [ "$WITH_DBIP" = 1 ]; then
  [ "$WITH_CITY" = 1 ] && { fetch_dbip city dbip-city-lite.mmdb || fail=1; }
  fetch_dbip country dbip-country-lite.mmdb || fail=1
  fetch_dbip asn dbip-asn-lite.mmdb || fail=1
fi

if [ "$WITH_FEEDS" = 1 ]; then
  fetch_feed tor_exits txt https://check.torproject.org/torbulkexitlist || fail=1
  fetch_feed firehol_level1 txt https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset || fail=1
  fetch_feed spamhaus_drop_v4 txt https://www.spamhaus.org/drop/drop_v4.json || fail=1
  fetch_feed spamhaus_drop_v6 txt https://www.spamhaus.org/drop/drop_v6.json || fail=1
  fetch_feed open_proxies txt https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/all.txt || fail=1
  fetch_feed aws json https://ip-ranges.amazonaws.com/ip-ranges.json || fail=1
  fetch_feed gcp json https://www.gstatic.com/ipranges/cloud.json || fail=1
  fetch_feed oracle json https://docs.oracle.com/iaas/tools/public_ip_ranges.json || fail=1
  fetch_feed digitalocean txt https://digitalocean.com/geo/google.csv || fail=1
  fetch_feed cloudflare_v4 txt https://www.cloudflare.com/ips-v4 || fail=1
  fetch_feed cloudflare_v6 txt https://www.cloudflare.com/ips-v6 || fail=1
  fetch_feed googlebot json https://developers.google.com/static/search/apis/ipranges/googlebot.json || fail=1
  fetch_feed google_special json https://developers.google.com/static/search/apis/ipranges/special-crawlers.json || fail=1
  fetch_feed google_fetchers json https://developers.google.com/static/search/apis/ipranges/user-triggered-fetchers.json || fail=1
  fetch_feed bingbot json https://www.bing.com/toolbox/bingbot.json || fail=1
  fetch_feed applebot json https://search.developer.apple.com/applebot.json || fail=1
fi

echo "---"
du -sh "$DATA_DIR" 2>/dev/null || true
ls -l "$DATA_DIR" "$FEED_DIR" 2>/dev/null | awk 'NF>=9 {printf "%10s  %s\n", $5, $9}'
if [ "$fail" != 0 ]; then
  echo "Some downloads failed; Intel keeps working from seed data and whatever was fetched." >&2
fi
echo "DB-IP Lite data: IP Geolocation by DB-IP (https://db-ip.com), CC-BY-4.0."
exit 0
