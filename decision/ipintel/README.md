# ipintel, enrich, signals/l1ip (T-003)

IP intelligence layer used by every decision:

| Package | Purpose |
|---|---|
| `decision/ipintel` | geo + ASN (DB-IP Lite mmdb), ASN class, Tor / known-bad / open-proxy lists, cloud ranges, verified-agent ranges, async rDNS verifier |
| `decision/ipintel/ipinteltest` | offline fixtures: mmdb files generated with `mmdbwriter`, feed samples in `testdata/` |
| `decision/enrich` | `enrich.New(intel) signal.Enricher`: geo/ASN/class/private + `Device` from UA and Client Hints |
| `decision/signals/l1ip` | `l1ip.New(intel, rdb) signal.Collector` with the nine `l1.ip.* / l1.asn.* / l1.agent.*` signals |

## Usage

```go
in, _ := ipintel.Load(ctx, ipintel.Options{
    DataDir: os.Getenv("AB_DATA_DIR"), RefreshInterval: 6 * time.Hour,
    HTTPClient: &http.Client{Timeout: 2 * time.Minute}, // nil = offline, disk cache only
})
defer in.Close()
enricher := enrich.New(in)
collector := l1ip.New(in, rdb) // rdb may be nil -> l1.ip.flagged disabled
```

`Load` never touches the network synchronously and never fails for missing files: with no data it still
classifies from the bundled seed lists and logs one warning per missing file. `Refresh(ctx)` (also run
by the background loop) downloads feeds (conditional GET with ETag; invalid/empty bodies are rejected before
the cache file is replaced), re-reads changed mmdb/feed files and swaps an immutable snapshot with an atomic
pointer. A failed download, corrupt file or parse error keeps the last good data for that source. Lookups are
lock-free.

## Data sources

| Data | Source | Notes |
|---|---|---|
| Geo, ASN | DB-IP Lite `dbip-city-lite.mmdb` (preferred) or `dbip-country-lite.mmdb`, `dbip-asn-lite.mmdb` in `AB_DATA_DIR` | updated monthly, `scripts/fetch-data.sh` |
| Datacenter ASNs | embedded seed `seed/datacenter_asns.txt` (94 ASNs) | best effort, extend freely |
| Datacenter ranges | AWS `ip-ranges.json`, GCP `cloud.json`, Oracle `public_ip_ranges.json`, DigitalOcean geofeed, Cloudflare `ips-v4/v6` | cached in `AB_DATA_DIR/feeds/` |
| Mobile / residential | embedded seeds (53 carriers, 84 ISPs) + AS-org-name heuristics | name-only matches get lower confidence |
| Tor exits | `check.torproject.org/torbulkexitlist` | |
| Known bad | FireHOL level1 netset, Spamhaus DROP (v4/v6 NDJSON; legacy text also parsed) | |
| Open proxies | monosans/proxy-list `all.txt` (optional, `ip:port` lines) | highest FP risk, lowest confidence (0.7) |
| Verified agents | Googlebot / special-crawlers / user-triggered-fetchers JSON, Bingbot JSON, Applebot JSON + embedded snapshot (`seed/agents.json`) + owner ASNs (Meta 32934, X 13414, LinkedIn 14413, Telegram 62041/59930/44907/...) | |

Feed cache layout: `AB_DATA_DIR/feeds/<name>.txt|json` plus `<name>.meta.json` (`fetchedAt`, `etag`, `url`, `bytes`).
Feed catalogue: `ipintel.Feeds`. Run `scripts/fetch-data.sh` to populate everything for local dev (`--no-city` skips the
~130 MB city database; `data/` is gitignored).

### Licenses

- **DB-IP Lite**: CC-BY-4.0. Attribution (keep in README and dashboard footer): *"IP Geolocation by DB-IP"* -
  <https://db-ip.com>. The `data/` directory is never committed.
- Published cloud / crawler range files are public documentation of the vendors. FireHOL level1, Spamhaus DROP,
  Tor bulk exit list and proxy lists are used as free public feeds; check each provider's terms before commercial
  redistribution (we only download, cache and parse them, never republish).

## Classification

`Info.Class` resolution order: datacenter (ASN seed list, then cloud-range feeds) -> mobile (ASN) -> residential (ASN) ->
AS-org-name heuristics (`hosting` / `mobile` / `residential` / `education` / `government`) -> `unknown`.
Private, loopback, link-local, CGNAT `100.64.0.0/10`, ULA `fc00::/7`, multicast and unspecified addresses set
`Private` and nothing else; `l1ip` emits no signals for them.

## Agent verification

`DetectAgent(ua)` maps a User-Agent to an agent family. `VerifyAgent(agent, ip)` verifies, in order: published/seed ranges,
owner ASN (only for agents whose owner does not rent out cloud capacity), cached forward-confirmed reverse DNS
(`RDNSVerifier`: PTR must end in the vendor suffix and the forward lookup must contain the IP; LRU + TTL, bounded
concurrency, request path never blocks: the first request relies on ranges only and a later request benefits from the
async result). Verdicts: `Verified` -> `l1.agent.verified` (VetoAllow); `Unverified` (we hold complete data and the IP
is not theirs) -> `l1.agent.claimed_unverified` (VetoBot); `Unknown` (e.g. DuckDuckBot, whose list is only a small
snapshot) -> no signal.

## Signals

| ID | Weight | Confidence |
|---|---|---|
| `l1.ip.tor_exit` | 3.0 | 0.95 |
| `l1.ip.known_bad` | 3.5 | 0.9 |
| `l1.ip.open_proxy` | 2.5 | 0.7 |
| `l1.ip.flagged` | 2.0 | 0.9 (one Redis GET `ab:ip:flagged:{ipHash}`) |
| `l1.asn.datacenter` | 3.2 | 0.9 (ASN/range) / 0.5 (name only) |
| `l1.asn.residential` | -0.6 | 0.8 / 0.4 (name only) |
| `l1.asn.mobile` | -0.9 | 0.8 / 0.4 (name only) |
| `l1.agent.verified` | 0 | 1, VetoAllow, returned alone |
| `l1.agent.claimed_unverified` | 4.0 | 1, VetoBot |

Default weights from the brief were kept. Trust signals are not emitted when the IP is on a Tor/bad/proxy list.
Datacenter alone (3.2 x 0.9 = 2.9 with the engine's bias -3) lands just under risk 50: a challenge candidate in
strict/balanced but never a bot verdict by itself.

## False-positive considerations

- **VPN users** are mostly datacenter ASNs: they get `l1.asn.datacenter` (challenge territory), never a bot verdict alone.
  Consumer VPNs on residential ranges are not detected here.
- **CGNAT / mobile carriers**: many humans share one IP; the CGNAT range `100.64/10` is treated as private (neutral). Mobile
  carriers earn a trust signal, so one abusive subscriber does not taint the carrier (no per-IP bad reputation without a list hit).
- **Corporate egress / universities**: shared IPs, often hosted in cloud ranges (SASE/ZTNA gateways run on AWS/Azure);
  these rely on whitelists. Education/government names are classified but not scored.
- **Stale lists**: Tor/proxy/FireHOL lists contain recycled IPs; confidences are < 1 and they refresh every 6 h. Cloud ranges
  also host legitimate users (Cloudflare WARP, iCloud Private Relay is on Cloudflare/Akamai/Fastly).
- **Crawler spoof veto** depends on fresh ranges. If Google changes ranges before the feed refresh, a genuine crawler on a new
  range gets `claimed_unverified` on its first request; the async rDNS then verifies it for later ones. Keep the refresh
  interval short in production and use whitelists for partners.

## Enrichment details

- UA parsing uses `github.com/mileusna/useragent`: a regex-free tokenizer (low allocation, ~2 us per parse, no startup cost),
  actively maintained, covers CriOS/FxiOS/EdgiOS/EdgA/SamsungBrowser. `uap-go` would need its ~1 MB regex table and
  is an order of magnitude slower. Results are cached in an LRU keyed by `UA + Sec-CH-UA-Mobile + Sec-CH-UA-Platform`.
- Client Hints only fill gaps (unknown OS/type); they never override the UA, because a UA/CH contradiction is a signal for other layers.
- In-app detection: Facebook (FBAN/FBAV/FB_IAB), Messenger, Instagram, TikTok (musical_ly/BytedanceWebview/trill), LinkedInApp,
  Snapchat, Line, Pinterest, WeChat, KakaoTalk, Google app -> `Device.InApp`, `Browser="webview"`. Android `; wv)` and iOS UAs
  with `AppleWebKit` + `Mobile/` but no `Safari/` token are generic WebViews (`InApp="webview"`).
- **iOS engine note**: Chrome (`CriOS`), Firefox (`FxiOS`), Edge (`EdgiOS`) on iOS are WebKit under the hood. `Device.Browser`
  records the brand, not the engine; any engine-specific reasoning must key off `OS == "ios"`.
- DB-IP Lite has no timezone field; `Timezone` is filled only when the database provides `location.time_zone`.

## Testing

```
go test -race ./decision/ipintel/... ./decision/enrich/... ./decision/signals/l1ip/...
go test -run xxx -bench . -benchmem ./decision/ipintel/ ./decision/enrich/ ./decision/signals/l1ip/
```

Unit tests are fully offline: mmdb fixtures are generated at test time with `github.com/maxmind/mmdbwriter`, feeds come from
`ipinteltest/testdata/`, HTTP is faked with a `RoundTripper`, DNS with a fake `Resolver`. On Windows the mmdb corrupt-file
replacement test is skipped (mapped files cannot be overwritten).
