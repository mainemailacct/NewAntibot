# ANTIBOT — Architecture & Contracts

Status: **authoritative for Milestone 1**. Workers MUST follow these contracts. If a contract looks wrong, implement the closest compliant solution and propose the change in your task report — do not silently diverge.

---

## 1. System overview

```
 visitor (browser / bot)
        │ TLS (ClientHello captured raw) + TCP SYN (Linux capture, optional)
        ▼
 ┌──────────────────────────── edge (Go) ─────────────────────────────┐
 │ transport capture → resolve link (Redis-backed in-mem cache)        │
 │ → build RequestContext → engine.Decide():                           │
 │     enrich (geo/ASN/UA) → whitelist short-circuit →                 │
 │     collectors L1..L8 (concurrent, per-collector deadline) →        │
 │     log-odds scorer → policy (mode thresholds, vetoes, degradation) │
 │ → action: 302 dest | interstitial JS token | 302 decoy | tarpit     │
 │ → decision event → NATS JetStream (async, never blocks request)     │
 └─────────────────────────────────────────────────────────────────────┘
        │ NATS ab.events.decision.v1                 ▲ Redis (link config, whitelist,
        ▼                                            │  domains, hot per-IP state)
 api ingest worker (TS) ──batch──► ClickHouse        │
 api (TS, Fastify) ◄──► Postgres (OLTP) ─publishes───┘
        ▲  REST + SSE
 dashboard (Next.js)
```

Design decisions (M1):
- **Edge + decision engine are Go**; the engine is an in-process library imported by the edge (no network hop on the hot path). A gRPC wrapper can be added later without changing `engine.Engine`.
- **API + ingest + dashboard + harness are TypeScript** (shared contracts, OpenAPI-first).
- **The edge never reads Postgres.** The API publishes link/domain/whitelist config to Redis; the edge reads Redis + keeps an in-memory cache invalidated by pub/sub and version polling.
- **ClickHouse** stores all decision events (time series, explainability log, ML feature vectors). Postgres stores OLTP data.
- **Licensing**: implement JA3 and JA4 (TLS client, BSD-3). Do **not** implement JA4H/JA4T/other JA4+ methods (FoxIO License restricts commercial use) — use our own header-order fingerprint and the Akamai H2 format instead. Do not copy p0f's `p0f.fp`; author our own TCP signature table. DB-IP Lite data is CC-BY-4.0 → attribution in README and dashboard footer.

## 2. Repository layout

```
/README.md                 local dev setup (docker compose up)
/go.mod                    module antibot  (single Go module for edge + decision)
/package.json              npm workspaces: api, dashboard, contracts/ts, testing/harness, sensor
/docker-compose.yml        infra services (+ app services added in T-014)
/.env.example              every AB_* variable documented, dev-only values
/contracts/
  openapi.yaml             REST contract (authoritative)
  schemas/link-config.schema.json
  schemas/decision-event.schema.json
  clickhouse/001_decision_events.sql
  redis.md                 Redis key/channel contract (mirrors §9)
  ts/                      @antibot/contracts — TS types + hashIp()
/internal/contract/        Go structs for LinkConfig, DomainConfig, ConfigEvent, DecisionEvent + Redis key / NATS subject helpers [T-001]
/decision/                 Go: signal types, engine, enrichment, fingerprints, signal collectors
  signal/                  core types (§5)                         [T-001]
  engine/                  types.go [T-001], implementation         [T-002]
  enrich/, ipintel/        geo/ASN/UA enrichment, IP feeds          [T-003]
  fingerprint/tlsfp        ClientHello parse, JA3, JA4              [T-005]
  fingerprint/tcpfp        SYN parse, OS inference                  [T-006]
  fingerprint/h2fp         Akamai H2 fingerprint, header-order fp   [T-007]
  signals/l1ip             [T-003]   signals/l1proxy [T-004]
  signals/l1tls            [T-005]   signals/l1tcp   [T-006]
  signals/l2http           [T-007]
/edge/
  cmd/edge/                main + wiring                            [T-009, wired by T-014]
  internal/transport       TLS peek listener, h1/h2 header capture  [T-008]
  internal/capture/syn     AF_PACKET SYN capture (linux)            [T-006]
  internal/server          handler, actions, challenge, dev routes  [T-009]
  internal/config          Redis link cache, whitelist, domains     [T-009]
  internal/events          NATS publisher                           [T-009]
/api/                      Fastify API + ingest worker              [T-010, T-011]
/dashboard/                Next.js dashboard                        [T-012]
/sensor/                   JS sensor (M2) — placeholder
/ml/                       training pipeline (M3) — placeholder
/infra/                    terraform/helm (M4) — placeholder
/testing/harness/          bot/human synthetic harness              [T-013]
/scripts/                  dev-certs.sh, fetch-data.sh, etc.
/data/                     downloaded datasets + dev certs (gitignored)
/docs/                     architecture, plan, tasks, reports
```

## 3. Tooling & conventions

- Host: Windows 11, Git Bash + PowerShell. Go 1.26, Node 26 / npm 11 (**no pnpm, no make**), Python 3.12 (`python` / `py`), Docker Desktop (compose v5, Linux containers), openssl. Scripts are bash (`scripts/*.sh`) and npm scripts.
- Go: `gofmt`, `go vet ./...`, tests `go test ./...`. `log/slog` JSON. Errors wrapped with `%w`; no panics on the request path. Context-aware, allocation-conscious on the hot path.
- TS: `strict: true`, ESM, ESLint + Prettier, Vitest. zod for validation. pino logs.
- Config via `AB_*` env vars only (see §12). No secrets in code; `.env` is gitignored.
- **Privacy**: never log raw client IPs or full UAs. Use `ipHash` (§11). Per-client Redis keys are keyed by `ipHash`, never raw IP.

## 4. Ports (dev)

| Service | Port |
|---|---|
| edge HTTPS | 8443 |
| edge HTTP (health, plain-HTTP redirects) | 8088 (8080 is taken on the dev host) |
| edge metrics | 9100 |
| api | 4000 |
| dashboard | 3000 |
| postgres / redis / nats / nats-monitor | 5432 / 6379 / 4222 / 8222 |
| clickhouse http / native | 8123 / 9000 |
| harness destination/decoy server | 7070 |

## 5. Go core types — package `antibot/decision/signal`  [written by T-001]

```go
type Layer uint8
const (
    LayerNetwork Layer = 1; LayerHTTP Layer = 2; LayerBrowser Layer = 3; LayerDevice Layer = 4
    LayerConsistency Layer = 5; LayerBehavior Layer = 6; LayerChallenge Layer = 7; LayerApplication Layer = 8
)

type Category string
const (
    CatNone Category = ""; CatDatacenter Category = "datacenter"; CatHeadless Category = "headless"
    CatResidentialProxy Category = "residential_proxy"; CatProxy Category = "proxy"; CatClickFarm Category = "click_farm"
    CatTor Category = "tor"; CatAutomationTool Category = "automation_tool"; CatKnownBad Category = "known_bad"
    CatVerifiedAgent Category = "verified_agent"; CatUnknownBot Category = "unknown_bot"
)

type Veto uint8
const ( VetoNone Veto = 0; VetoAllow Veto = 1; VetoBot Veto = 2 )

// Def describes a signal. DefaultWeight is in log-odds points at Score=1, Confidence=1.
// Negative weights are allowed for trust signals (e.g. residential ISP, valid clearance).
type Def struct {
    ID string; Layer Layer; DefaultWeight float64; Category Category; Description string
}

type Signal struct {
    ID         string            // "l{layer}.{area}.{name}", e.g. "l1.asn.datacenter"
    Layer      Layer
    Score      float64           // [0,1] strength
    Confidence float64           // [0,1]
    Veto       Veto
    Category   Category          // overrides Def.Category when non-empty
    Detail     string            // human-readable, no PII
    Evidence   map[string]string // small, no PII
}

type Header struct{ Name, Value string } // Name exactly as on the wire (h2: lowercase)

type TLSInfo struct {
    RawClientHello    []byte // handshake message starting at HandshakeType (0x01), reassembled across records
    ServerName        string
    NegotiatedALPN    string
    NegotiatedVersion uint16
}
type TCPInfo struct {
    RawSYN  []byte // IPv4/IPv6 header + TCP header of the client's SYN
    Trusted bool   // false when the SYN came through a NAT/proxy we know rewrites it
}
type H2Frame struct { Type, Flags uint8; StreamID uint32; Payload []byte }
type H2Info struct {
    Frames            []H2Frame // all frames the client sent before (and including) the first HEADERS frame on the connection
    PseudoHeaderOrder []string  // e.g. [":method", ":authority", ":scheme", ":path"] for THIS request
}

type ASNClass string // "residential"|"mobile"|"datacenter"|"hosting"|"education"|"government"|"business"|"unknown"

type DeviceInfo struct {
    Type           string // "mobile"|"tablet"|"desktop"|"bot"|"unknown"
    OS             string // "ios"|"android"|"windows"|"macos"|"linux"|"chromeos"|"other"
    OSVersion      string
    Browser        string // "chrome"|"edge"|"firefox"|"safari"|"opera"|"samsung"|"webview"|"other"
    BrowserVersion string
    BrowserMajor   int
    InApp          string // "facebook"|"instagram"|"tiktok"|"linkedin"|"" ...
}

type Enrichment struct {
    Country, Region, City, Timezone string // Country = ISO-3166 alpha-2 or ""
    ASN      uint32
    ASOrg    string
    ASNClass ASNClass
    IsPrivate bool // RFC1918/loopback/CGNAT-range/ULA — never penalize on IP-based signals
    Device   DeviceInfo
}

type RequestContext struct {
    RequestID  string
    ReceivedAt time.Time
    ClientIP   netip.Addr     // after trusted-proxy / dev test-header resolution
    IPHash     string         // see §11
    RemoteAddr netip.AddrPort // raw socket peer
    Method, Host, Path, RawQuery, Proto string // Proto "HTTP/1.1" | "HTTP/2.0"
    Headers    []Header       // wire order
    UserAgent  string
    Cookies    map[string]string
    TLS        *TLSInfo // nil if plain HTTP
    TCP        *TCPInfo // nil if unavailable
    H2         *H2Info  // nil unless HTTP/2
    Enrich     Enrichment
    OrgID, LinkID string
    Attrs      map[string]string // edge-computed facts, see keys below
}
// Attrs keys set by the edge before Decide():
//   "device_id"     validated value of the __ab_id device cookie (signed random ID, 1 year, HttpOnly, Secure, SameSite=Lax)
//   "device_id_new" "1" when the edge minted a new device ID on this request
//   "clearance"     "valid" | "invalid" | "" (challenge clearance cookie __ab_clr)
//   "ja4", "ja3", "h2_fp", "header_fp"  fingerprints computed by the edge (when available)
// Dev test headers (x-ab-test-*) are removed from Headers before collectors run.

type Enricher interface  { Enrich(ctx context.Context, rc *RequestContext) error }
type Collector interface {
    Name() string
    Layer() Layer
    Defs() []Def
    Collect(ctx context.Context, rc *RequestContext) ([]Signal, error) // must honor ctx deadline
}

// Registry of signal Defs. Collectors' Defs() are registered at wiring time.
type Registry struct{ /* … */ }
func NewRegistry() *Registry
func (r *Registry) Register(defs ...Def) error // error on duplicate ID
func (r *Registry) Lookup(id string) (Def, bool)
func (r *Registry) All() []Def // sorted by ID

func HashIP(key []byte, ip netip.Addr) string // §11
```

## 6. Engine — package `antibot/decision/engine`  [types by T-001, implementation by T-002]

```go
type Mode string          // "strict" | "balanced" | "permissive"
type ChallengeType string // "none" | "invisible" | "pow" | "interactive"
type BotAction string     // "decoy" | "tarpit" | "block"
type Action string        // "ALLOW" | "CHALLENGE" | "BLOCK" | "DECEIVE" | "WHITELIST"

type Thresholds struct { Challenge, Bot float64 } // risk in [0,100]

type Policy struct {
    Mode            Mode
    ChallengeType   ChallengeType
    BotAction       BotAction
    Thresholds      *Thresholds         // nil → mode defaults
    WeightOverrides map[string]float64  // signal ID → weight
    DisabledSignals []string
}

type Contribution struct {
    SignalID string; Layer signal.Layer; Category signal.Category
    Score, Confidence, Weight, Points float64 // Points = log-odds actually added (after layer cap scaling)
    Detail string
}

type Decision struct {
    RequestID     string
    Action        Action
    ChallengeType ChallengeType // set when Action == CHALLENGE
    BotAction     BotAction     // echo of policy
    Risk          float64       // 0..100
    LogOdds       float64
    Category      signal.Category
    Contributions []Contribution // sorted by |Points| desc, zero-point signals omitted
    LayerTotals   map[signal.Layer]float64
    VetoedBy      string   // signal ID, or "whitelist"
    Degraded      []string // collector names that errored or timed out
    Reasons       []string // top 3 human-readable reasons
    Features      map[string]float64 // signal ID → Score*Confidence (0 for silent collectors' defs) — ML feature vector
    EngineVersion string
    Duration      time.Duration
}

type WhitelistChecker interface { Contains(orgID string, ip netip.Addr) bool } // CC-1: per-org; engine passes rc.OrgID
type Model interface { // M3: pluggable ML scorer returning log-odds adjustment
    Name() string
    Predict(features map[string]float64) (logOdds float64, err error)
}

type Config struct {
    Bias             float64       // default -3.0
    LayerCapPos      float64       // default 4.0 (max positive points per layer)
    LayerCapNeg      float64       // default 2.0 (max negative points per layer, absolute)
    CollectorTimeout time.Duration // default 25ms
    Registry         *signal.Registry
    Whitelist        WhitelistChecker // may be nil
    Model            Model            // may be nil (M1: nil)
    Version          string
}

type Engine interface {
    Decide(ctx context.Context, rc *signal.RequestContext, p Policy) Decision
}
func New(cfg Config, enricher signal.Enricher, collectors ...signal.Collector) (Engine, error)
```
T-001 ships `engine/types.go` (contract) plus `engine/stub.go` containing a placeholder `New` that always returns ALLOW, so the edge compiles in parallel. T-002 deletes `stub.go` and provides the real `New`.

### 6.1 Scoring (deterministic, explainable)
1. `enricher.Enrich(rc)` (errors → degraded "enrich", continue).
2. Whitelist: if `cfg.Whitelist.Contains(rc.OrgID, rc.ClientIP)` → `Action=WHITELIST`, `VetoedBy="whitelist"`, no collectors run.
3. Run all collectors concurrently, each with `ctx` deadline = `CollectorTimeout`. Error/timeout → collector name in `Degraded`, its signals ignored.
4. For each signal (skip disabled): `w = override ?? def.DefaultWeight`; `pts = w * Score * Confidence`.
5. Per layer: sum positive and negative points separately; scale positives down proportionally if sum > `LayerCapPos`, negatives if |sum| > `LayerCapNeg`. Contributions report the scaled points.
6. `z = Bias + Σ layers + (Model ? Predict(Features) : 0)`; `Risk = 100 / (1 + e^(−z))`.
7. Category = category of the positive contribution with the largest points (signal.Category, else Def.Category); `CatNone` if no positive contribution.

### 6.2 Policy → Action
Default thresholds (risk): `strict {Challenge: 30, Bot: 60}`, `balanced {45, 80}`, `permissive {70, 92}`.
- Any `VetoAllow` signal → `ALLOW` (Category from that signal, e.g. verified_agent). VetoAllow beats VetoBot.
- Else any `VetoBot` signal → bot action.
- Else `Risk >= Bot` → bot action; `Risk >= Challenge` → `CHALLENGE`; else `ALLOW`.
- Bot action mapping: `decoy → DECEIVE`, `tarpit → BLOCK` (edge tarpits), `block → BLOCK` (edge returns 403; UI warns — not recommended for marketing links).
- CHALLENGE resolution: `ChallengeType=none` → `ALLOW`. Permissive mode never yields `interactive` (downgrade to `invisible`). M1 edge implements `invisible`; `pow`/`interactive` fall back to `invisible` until M3.
- **Degradation (fail-safe)**: if `len(Degraded) > 0` and action would be `ALLOW` and `Risk >= Challenge − 15` → `CHALLENGE` (unless ChallengeType=none). Whitelist/VetoAllow are never degraded into challenges (fail-open for trusted traffic).
- `Reasons`: top 3 positive contributions' `Detail` (fallback to Def.Description).

## 7. Fingerprint & signal packages (function contracts)

```go
// antibot/decision/fingerprint/tlsfp            [T-005]
func Parse(raw []byte) (*ClientHello, error)          // raw = signal.TLSInfo.RawClientHello
func JA3(ch *ClientHello) (full string, md5hex string) // GREASE removed per spec
func JA4(ch *ClientHello, transport byte) string       // transport 't' (TCP) | 'q' (QUIC)
// antibot/decision/fingerprint/tcpfp            [T-006]
func ParseSYN(raw []byte) (*SYN, error)
func Signature(s *SYN) string                          // our own compact signature format
func GuessOS(s *SYN) OSGuess                           // {Family string; Confidence float64; InitialTTL, Hops int}
// antibot/decision/fingerprint/h2fp             [T-007]
func Akamai(frames []signal.H2Frame, pseudoOrder []string) (string, error) // "S[;]|WU|P[,]|PS[,]"
func HeaderOrder(headers []signal.Header) string        // canonical header-name order fingerprint
```

Collector constructors (each returns `signal.Collector`):

| Package | Constructor | Signal IDs (minimum) |
|---|---|---|
| `signals/l1ip` [T-003] | `New(intel *ipintel.Intel, rdb redis.UniversalClient)` (rdb nil → `l1.ip.flagged` disabled) | `l1.ip.tor_exit`, `l1.ip.known_bad`, `l1.ip.open_proxy`, `l1.ip.flagged`, `l1.asn.datacenter`, `l1.asn.residential` (trust, −), `l1.asn.mobile` (trust, −), `l1.agent.verified` (VetoAllow), `l1.agent.claimed_unverified` |
| `signals/l1proxy` [T-004] | `New(rdb redis.UniversalClient, cfg Config)` | `l1.proxy.fp_diversity`, `l1.proxy.ip_churn`, `l1.proxy.velocity`, `l1.proxy.session_burst` |
| `signals/l1tls` [T-005] | `New(profiles *tlsfp.ProfileDB)` | `l1.tls.automation_lib`, `l1.tls.ua_mismatch`, `l1.tls.legacy`, `l1.tls.browser_match` (trust, −), `l1.tls.plaintext` |
| `signals/l1tcp` [T-006] | `New()` | `l1.tcp.os_mismatch`, `l1.tcp.tunnel_mss`, `l1.tcp.uncommon_stack`, `l1.tcp.ttl_anomaly` |
| `signals/l2http` [T-007] | `New(profiles *h2fp.ProfileDB)` | `l2.ua.automation_tool` (VetoBot for unambiguous tools), `l2.headers.order_mismatch`, `l2.secfetch.missing`, `l2.ch.inconsistent`, `l2.h2.fingerprint_mismatch`, `l2.headers.accept_anomaly` |

Enrichment: `enrich.New(intel *ipintel.Intel, opts ...) signal.Enricher` [T-003] fills `rc.Enrich` (geo, ASN, ASNClass, IsPrivate, Device from UA + Client Hints). `ipintel.Intel` loads DB-IP Lite mmdb files from `AB_DATA_DIR` and feed lists, refreshing asynchronously; it must work offline with bundled seed lists.

**False-positive guardrail for all collectors:** marketing traffic includes in-app browsers (Facebook/Instagram/TikTok/LinkedIn/Snapchat WebViews, Android WebView, iOS WKWebView/SFSafariViewController), corporate TLS-intercepting proxies, privacy browsers (Brave, Firefox RFP), VPN users and mobile-carrier CGNAT. None of these alone may push a request over the balanced Bot threshold. Private/loopback client IPs are neutral for IP-based signals.

## 8. Edge transport contract — `antibot/edge/internal/transport`  [T-008]

```go
type ServerConfig struct {
    Handler           http.Handler
    TLSConfig         *tls.Config   // must offer ALPN "h2","http/1.1"
    SYNSource         SYNSource     // may be nil
    HandshakeTimeout  time.Duration // default 5s
    ReadHeaderTimeout time.Duration // default 10s
    IdleTimeout       time.Duration // default 60s
    MaxConns          int           // 0 = unlimited
    Logger            *slog.Logger
}
type Server struct{ /* … */ }
func NewServer(cfg ServerConfig) *Server
func (s *Server) Serve(ln net.Listener) error        // own accept loop: peek ClientHello → TLS handshake → h2 (x/net/http2 ServeConn) or h1 (net/http) over a decrypted-byte tap
func (s *Server) Shutdown(ctx context.Context) error
type ConnInfo struct { /* per-connection capture state */ }
func FromContext(ctx context.Context) (*ConnInfo, bool) // works on r.Context() inside Handler
func (ci *ConnInfo) TLS() *signal.TLSInfo
func (ci *ConnInfo) RequestCapture(r *http.Request) (headers []signal.Header, h2 *signal.H2Info) // wire-order headers for THIS request
func (ci *ConnInfo) SetTCP(t *signal.TCPInfo)
func (ci *ConnInfo) TCP() *signal.TCPInfo
type SYNSource interface { Lookup(remote netip.AddrPort) (*signal.TCPInfo, bool) } // implemented by edge/internal/capture/syn [T-006]
```
Because `*tls.Conn` must be wrapped to observe decrypted bytes (which disables net/http's built-in h2), the transport runs its own accept loop and dispatches to `http2.Server.ServeConn` or a `net/http` server fed through a channel listener; handlers must use `ConnInfo`, not `r.TLS`. Go's `net/http` also discards header order, so the transport passively parses the raw decrypted byte stream (HTTP/1.1 header lines; HTTP/2 frames with a per-connection HPACK decoder) and matches captured header blocks to requests by (method, path) FIFO.

## 9. Redis contract (DB 0 in prod; worker isolation rules in docs/tasks/_common.md)

| Key / channel | Type | Writer → Reader | Content |
|---|---|---|---|
| `ab:link:{host}:{slug}` | STRING (JSON LinkConfig) | api → edge | `host` lowercased; shared default domain uses literal `_default` |
| `ab:linkid:{linkId}` | STRING | api | `"{host}:{slug}"` reverse index |
| `ab:link:clicks:{linkId}` | STRING int | edge (INCR) → api | counted on ALLOW/WHITELIST that reached a destination |
| `ab:domain:{host}` | STRING JSON | api → edge | `{"orgId":"…","verified":true,"defaultDecoyUrl":null}` |
| `ab:whitelist:cidrs:{orgId}` | SET | api → edge | CIDR strings (`1.2.3.4/32`, `2001:db8::/48`) for one org; applies only to that org's links. `{orgId}` = `_global` is a platform-wide set (ops only, not writable through the org API) |
| `ab:whitelist:version` | STRING int | api INCR → edge polls every 5 s | global counter; on change the edge reloads all `ab:whitelist:cidrs:*` sets (SCAN) |
| `ab:config:version` | STRING int | api INCR on any link/domain change | |
| `ab:ip:flagged:{ipHash}` | STRING JSON, TTL 7 d (24 h for residential/other) | edge → edge | `{"reason":"…","risk":93.1,"ts":"…","conf":1.0,"class":"datacenter"}` written when Risk ≥ 90 and action is BOT. M2 (T-027b): never for `asnClass` mobile or private/CGNAT; residential/other only after ≥ 2 distinct bot devices or UA families within 24 h (candidates in `ab:ip:flagcand:{ipHash}` SET, TTL 24 h), then TTL 24 h and `conf` 0.5; datacenter/hosting unchanged |
| `ab:chal:used:{nonce}` | STRING, TTL 300 s | edge | challenge nonce replay guard (SET NX) |
| `ab:px:*` | various | edge (l1proxy) | proxy/velocity hot state, keyed by ipHash / fingerprint hash, all with TTL |
| channel `ab:config:events` | PUB/SUB | api → edge | `{"type":"link.upsert"|"link.delete"|"domain.upsert"|"domain.delete"|"whitelist.changed","host":"…","slug":"…","linkId":"…","orgId":"…"}` |

Whitelist propagation: edge reloads the org's set on `whitelist.changed` (with `orgId`) **and** polls `ab:whitelist:version` every 5 s → changes effective in ≤ 10 s (requirement: 30 s). **Tenant isolation:** an org's whitelist never affects another org's links; a request is whitelisted iff `ClientIP` is in `ab:whitelist:cidrs:{link.orgId}` or `ab:whitelist:cidrs:_global`. (Contract change CC-1, decided during M1 review: the original single global set let one tenant bypass protection on all tenants' links.) Link cache: in-memory TTL 5 s + pub/sub invalidation.

### 9.1 LinkConfig JSON (`contracts/schemas/link-config.schema.json`)
```json
{
  "v": 1, "id": "uuid", "orgId": "uuid", "host": "_default", "slug": "abc123",
  "destinationUrl": "https://shop.example.com/p?aff=123",
  "status": "active",                       // active|paused|disabled|disabled_abuse
  "protection": { "mode": "balanced", "challengeType": "invisible", "botAction": "decoy", "decoyUrl": null },
  "targeting": [ { "id": "r1", "priority": 10,
                   "match": { "countries": ["CH"], "devices": ["mobile"], "os": ["ios"] },
                   "destinationUrl": "https://apps.apple.com/…" } ],
  "geoFence": { "mode": "allow", "countries": ["CH","FR"] },   // or null
  "expiresAt": null, "clickCap": null,
  "paramMode": "destination_wins",          // destination_wins|incoming_wins|drop_incoming
  "appendParams": { "utm_source": "ab" },
  "fallbackUrl": null,
  "orgDefaultDecoyUrl": "https://example.com/",
  "updatedAt": "2026-11-24T18:00:00Z"
}
```
Semantics: targeting rules sorted by `priority` desc; first rule where every specified match field contains the visitor's value wins (omitted field = any). Geo-fence violation → `fallbackUrl` ?? decoy. Expired / cap reached / paused → `fallbackUrl` ?? neutral 404 page. Decoy URL resolution: `protection.decoyUrl ?? domain.defaultDecoyUrl ?? orgDefaultDecoyUrl ?? AB_DEFAULT_DECOY_URL`. `destination_wins` is the default so incoming params can never overwrite an affiliate ID baked into the destination. Incoming params are never forwarded to decoys.

## 10. Event contract

NATS JetStream stream `AB_EVENTS`, subjects `ab.events.>`; decision events on **`ab.events.decision.v1`** (JSON, one event per message). Edge publishing is async with a bounded buffer; on overflow events are dropped and counted (`ab_events_dropped_total`). Ingest consumer: durable `ab-ingest`.

Event (`contracts/schemas/decision-event.schema.json`), snake_case:
```
event_id (UUIDv7), event_type ("decision"|"challenge_pass"|"challenge_fail"), ts (RFC3339Nano UTC),
request_id, org_id, link_id, host, slug,
action ("ALLOW"|"CHALLENGE"|"BLOCK"|"DECEIVE"|"WHITELIST"|"NONE"),
outcome ("destination"|"targeted"|"decoy"|"tarpit"|"block"|"challenge"|"fallback"|"not_found"|"expired"|"paused"|"capped"|"geofenced"),
dest_host (host only of the URL we redirected to, no path/query),
risk, log_odds, mode, challenge_type, bot_action, category,
is_human (action ∈ {ALLOW, WHITELIST} && category != "verified_agent", or event_type=challenge_pass),
verified_agent, whitelisted,
country, asn, asn_class, device_type, os, browser, browser_major, in_app,
ip_hash, ja4, ja3_hash, h2_fp, header_fp, tcp_os, ua_hash (first 16 hex of sha256(UA)),
signals: [{id, layer, score, conf, weight, points}], degraded: [string],
features: {signal_id: float}, latency_us, engine_version
```
ClickHouse: database `antibot`, table `decision_events` (MergeTree, `PARTITION BY toYYYYMM(ts)`, `ORDER BY (org_id, link_id, ts)`, `TTL ts + INTERVAL 90 DAY` = default retention), DDL in `contracts/clickhouse/`.

## 11. Privacy primitives

`ipHash = lowercase hex( HMAC-SHA256(key = UTF-8 bytes of AB_IP_HASH_KEY, msg = canonical IP string) )[:32]` where canonical = Go `netip.Addr.String()` after `Unmap()` (IPv4 dotted quad; IPv6 RFC 5952 lowercase). Implemented identically in Go (`signal.HashIP`) and TS (`@antibot/contracts` `hashIp`) with a shared test vector file `contracts/test-vectors/iphash.json`.
Retention: ClickHouse TTL 90 d (configurable), Redis hot state ≤ 7 d. Data deletion: API endpoint deletes all events for an `ipHash` (§12 of OpenAPI). Fingerprinting is disclosed in the privacy notice template (M4 deliverable).

## 12. Environment variables (dev values in `.env.example`)

`AB_ENV` (dev|prod) · `AB_IP_HASH_KEY` · `AB_TOKEN_KEY` (challenge/clearance HMAC) · `AB_SESSION_SECRET` · `AB_REDIS_URL` · `AB_DATABASE_URL` · `AB_CLICKHOUSE_URL` · `AB_CLICKHOUSE_DB` · `AB_CLICKHOUSE_USER` · `AB_CLICKHOUSE_PASSWORD` · `AB_NATS_URL` · `AB_DEFAULT_HOSTS` (e.g. `localhost,127.0.0.1`) · `AB_PUBLIC_BASE_URL` (`https://localhost:8443`) · `AB_DEFAULT_DECOY_URL` · `AB_DATA_DIR` (`./data`) · `AB_EDGE_TLS_CERT` / `AB_EDGE_TLS_KEY` · `AB_EDGE_HTTPS_ADDR` (`:8443`) · `AB_EDGE_HTTP_ADDR` (`:8088`) · `AB_EDGE_METRICS_ADDR` (`:9100`) · `AB_DECISION_COLLECTOR_TIMEOUT_MS` (25) · `AB_TRUSTED_PROXIES` (CIDRs) · `AB_TCP_FP_ENABLED` (0 in local compose: Docker Desktop NAT rewrites SYNs) · `AB_TCP_FP_IFACE` · `AB_TCP_FP_PORT` · `AB_TCP_FP_UNTRUSTED_CIDRS` · `AB_TARPIT_MAX` (500) · `AB_DEV_TRUST_TEST_HEADERS` (0) · `AB_DEV_DEBUG` (0) · `AB_AUTH_STUB` (0) · `AB_API_URL` (dashboard → api) · `AB_GSB_API_KEY` (optional Safe Browsing) · `AB_SEED_PASSWORD`.

**Dev/test hooks (refused unless `AB_ENV=dev`):**
- `X-AB-Test-Client-IP: <ip>` overrides `ClientIP` when `AB_DEV_TRUST_TEST_HEADERS=1` (harness simulates datacenter/residential/Tor IPs).
- `AB_DEV_DEBUG=1`: edge adds `X-AB-Debug: action=…; risk=…; cat=…; req=…` and serves `GET /__ab/dev/decisions?slug=<slug>&limit=<n>` → JSON array of recent decisions (in-memory ring buffer, 10k) `[{requestId, ts, slug, action, outcome, risk, category, destinationHost, signals:[{id, points, detail}], degraded}]`.

Edge reserved paths: `/__ab/*` (challenge `/__ab/c/verify`; sensor `/__ab/s/*` in M2; dev routes), `/healthz`, `/readyz`, `/robots.txt` (`Disallow: /`), `/favicon.ico` (204).

## 13. REST API (summary — `contracts/openapi.yaml` is authoritative)

Base `/v1`, JSON, cookie session `ab_session` (HttpOnly, SameSite=Lax, Secure in prod). State-changing requests require `Content-Type: application/json` and an allowed `Origin`. Errors: `{"error":{"code":"string","message":"string","details":{}}}`. Lists: `?limit=&cursor=` → `{"items":[…],"nextCursor":null}`.

- Auth: `POST /auth/register` {email,password,name,orgName} · `POST /auth/login` · `POST /auth/logout` · `GET /auth/me` → {user, org, role}
- Links: `GET/POST /links` · `GET/PATCH/DELETE /links/{id}` · `GET /links/{id}/qr?format=png|svg&size=256`
- Domains: `GET/POST /domains` · `POST /domains/{id}/verify` · `DELETE /domains/{id}`
- Whitelist: `GET/POST /whitelist` · `DELETE /whitelist/{id}`
- Analytics: `GET /analytics/overview?from&to&linkId` · `GET /analytics/timeseries?from&to&interval=minute|hour|day&linkId` · `GET /analytics/breakdown?dimension=country|device_type|os|browser|category|asn_class|action&from&to&linkId` · `GET /analytics/decisions?linkId&action&category&limit&cursor` (decision log with signals) · `GET /analytics/export?format=csv|json&from&to&linkId`
- Live: `GET /stream/decisions` (SSE, org-scoped, event `decision`, heartbeat 15 s)
- Abuse: `POST /abuse/reports` (public, rate-limited) · `GET /abuse/reports` (admin) · `PATCH /abuse/reports/{id}`
- Privacy: `POST /privacy/delete` {ip | ipHash} → deletes analytics events for that hash
- Audit: `GET /audit-log`
- `GET /healthz`

Entities: **User** {id,email,name,createdAt} · **Org** {id,name} · **Link** {id,orgId,host,slug,shortUrl,destinationUrl,title,tags[],status,protection{mode,challengeType,botAction,decoyUrl},targeting[],geoFence,expiresAt,clickCap,clickCount,paramMode,appendParams,fallbackUrl,createdAt,updatedAt} · **Domain** {id,host,status(pending|verified|failed),verification{recordName,recordType:"TXT",recordValue},defaultDecoyUrl,createdAt,verifiedAt} · **WhitelistEntry** {id,cidr,note,createdAt,createdBy} · **AbuseReport** {id,url,reason,details,status(open|actioned|dismissed),createdAt} · **AuditEntry** {id,actorId,action,entityType,entityId,diff,createdAt} · **Overview** {from,to,totals{clicks,human,bots,challenged,whitelisted,verifiedAgents},botsByCategory{},humanRate} · **TimeseriesPoint** {t,total,human,bot,challenged} · **BreakdownRow** {key,total,human,bot} · **DecisionLogEntry** (event subset incl. signals).

API auth stub (dev only, `AB_AUTH_STUB=1`): `app.authenticate` accepts headers `X-AB-Dev-User` / `X-AB-Dev-Org` → `request.auth = {userId, orgId, role:"owner"}`.

## 14. Product guardrails (non-negotiable)

1. Invisible by default. No interactive challenge on permissive links, ever. Report human false-positive rate; target < 1 %.
2. No obvious 403s on marketing links: default bot action is decoy; tarpit available; 403 only by explicit per-link opt-in.
3. Whitelisted IPs always pass, regardless of signals; propagation ≤ 30 s.
4. **Not a cloaking tool by default.** Verified crawlers / link-preview bots (Googlebot, Bingbot, Applebot, facebookexternalhit, Twitterbot, LinkedInBot, Slackbot, TelegramBot, WhatsApp, Google Safe Browsing) verified by published IP ranges / forward-confirmed rDNS get the **real destination** (`l1.agent.verified`, VetoAllow) and are counted as verified agents, not humans. Destinations are screened on create/update (local blocklist + optional Safe Browsing / URLhaus), there is a public abuse-report endpoint and admin takedown. **Opt-in cloaking** (`AB_CLOAK_VERIFIED_AGENTS=1`, §18.8) instead answers those verified agents with a fixed HTML page (`AB_CLOAK_HTML` / `AB_CLOAK_HTML_FILE`, status 200) or the byte-identical unknown-slug 404 (no HTML configured); humans and unverified bots are unaffected.
5. Privacy: ipHash everywhere, no PII in logs, retention TTLs, deletion endpoint.
6. No circumvention of third-party systems.

---

## 15. Milestone 2 contracts — JS sensor, layers 3–5, two-phase decisions  [supervisor, M2]

M2 adds a browser sensor that runs on a neutral interstitial page, three new detection layers, device history, and the platform features missing from M1 (API keys, TOTP, members, platform admin). Everything below is **additive**: M1 behaviour stays valid when the sensor is off.

### 15.1 Two-phase decision flow
1. **Request phase** (`rc.Phase = "request"`, today's flow): L1/L2 collectors run on the navigation request.
   - WHITELIST / VetoAllow (verified agent) → as in M1 (never a sensor page: the anti-cloaking guarantee).
   - Bot action (VetoBot or `Risk ≥ Bot`) → bot action immediately (no sensor).
   - Valid clearance cookie (§15.6) → decide on phase-1 signals only (fast path, no interstitial).
   - Otherwise, if the link's **sensor mode** (§15.7) requires it → serve the **sensor page** (`outcome = "sensor"`).
   - Otherwise → the M1 rules (ALLOW, or CHALLENGE → M1 invisible token page when the sensor is unavailable).
2. **Sensor phase** (`rc.Phase = "sensor"`): the sensor page loads the sensor script, collects L3/L4/L5 data within its budget, and POSTs an encrypted payload to `/__ab/s/collect`. The edge restores the phase-1 snapshot, runs the sensor-phase collectors, re-scores **phase-1 signals + sensor-phase signals together**, and answers `{"u": "<url>"}`.
   - ALLOW / WHITELIST → destination (targeting and params as in M1) + clearance cookie.
   - DECEIVE / BLOCK (any bot action) → decoy URL. Never a 403 at this point.
   - CHALLENGE (still ambiguous) → the link's escalation challenge; in M2 none exists (PoW/interactive arrive in M3), so → ALLOW (fail-open on ambiguity, FP guardrail).
3. **No JavaScript**: the page has a `<noscript>` link to `/__ab/s/nojs?t=<ticket>` → the sensor phase runs with `rc.Sensor = nil` and the signal `l3.sensor.no_js`.
4. **Degradation**: if the ticket store (Redis) or the sensor bundle is unavailable, the edge falls back to the M1 flow and marks `Degraded: ["sensor"]`.

**Budget (NFR):** sensor collection ≤ 250 ms on a mid-range phone (hard deadline in the script: unfinished probes are reported as missing); sensor page → redirect issued ≤ 500 ms p50; server-side `/__ab/s/collect` decision ≤ 50 ms p99.

### 15.2 Go contract changes (package `antibot/decision/signal`, `engine`)
```go
type Phase string
const ( PhaseRequest Phase = "request"; PhaseSensor Phase = "sensor" )

// added to RequestContext (zero values = M1 behaviour):
//   Phase  Phase        // "" is treated as PhaseRequest
//   Sensor *SensorData  // decoded payload (§15.3); nil in the request phase and for no-JS
//   Prior  []Signal     // phase-1 signals replayed into the sensor-phase score

// Optional interface. Collectors that do not implement it run only in PhaseRequest.
type PhasedCollector interface { Phases() []Phase }
```
Engine: in `PhaseSensor` it runs only collectors whose `Phases()` contain `PhaseSensor`, adds `rc.Prior` to the signal set **before** layer capping (prior signals keep their IDs and layers; a sensor-phase collector never re-emits a prior ID), then scores exactly as §6.1. Whitelist is checked again. `Decision` gains `Phase Phase`. `engine.Config` gains nothing; `Model` stays nil until M3.

`SensorData` (Go struct in `antibot/decision/signal`, JSON tags = the payload schema) mirrors §15.3 one-to-one; unknown fields are ignored, missing fields are zero/nil and mean "probe unavailable" — collectors must treat missing as neutral, never as suspicious, except where a signal says otherwise.

### 15.3 Sensor payload (`contracts/schemas/sensor-payload.schema.json`, decoded form)
```json
{
  "v": 1, "build": "b1a2c3", "dur": 143, "err": ["webgpu:timeout"],
  "l3": {
    "webdriver": false,                 // navigator.webdriver
    "autoGlobals": [],                  // names found: cdc_*, __playwright*, __pwInitScripts, callPhantom, _phantom, domAutomation, __nightmare, __selenium_unwrapped, __webdriver_*, ...
    "cdp": false,                       // DevTools/Runtime.enable side effect (Error.stack getter / console serialisation probe)
    "nativeTamper": [],                 // API names whose Function.prototype.toString or descriptors look non-native
    "headless": { "outerZero": false, "chromeObj": true, "plugins": 5, "mimeTypes": 2,
                  "permNotif": "default", "permQuery": "prompt", "hasFocus": true, "visibility": "visible" },
    "iframe":   { "match": true, "diff": [] },      // fresh same-origin iframe: navigator/screen/WebGL equal to top frame?
    "wasm":     { "ok": true, "t": 3.1, "fpDrift": false },
    "webcrypto": true
  },
  "l4": {
    "canvas": { "h": "9f2c…", "noise": false },     // h: client-side 64-bit hex hash of 2D render; noise: two renders differ
    "webgl":  { "vendor": "Google Inc. (Intel)", "renderer": "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics …)", "h": "…", "ext": 34 },
    "webgpu": { "vendor": "intel", "arch": "gen-12lp" },
    "audio":  { "h": "…" },
    "fonts":  { "h": "…", "n": 17, "found": ["Segoe UI", "Calibri", "…"] },   // subset of a fixed probe list shipped in the sensor
    "hw":     { "cores": 8, "mem": 8, "touch": 0, "platform": "Win32", "battery": true,
                "media": { "audioin": 1, "videoin": 1, "audioout": 2 } },
    "screen": { "w": 1920, "h": 1080, "aw": 1920, "ah": 1032, "dpr": 1, "cd": 24, "iw": 1440, "ih": 900, "ow": 1456, "oh": 1000 },
    "mq":     { "dark": false, "pointer": "fine", "hover": true, "gamut": "srgb", "reduced": false },
    "webrtc": { "done": true, "publicIps": ["203.0.113.7"], "hasLocal": true }   // srflx IPs only; LAN IPs never sent (hasLocal = a host candidate existed)
  },
  "l5": {
    "tz": "Europe/Zurich", "tzOffset": -60, "lang": "de-CH", "langs": ["de-CH", "de", "en"],
    "ua": "Mozilla/5.0 …", "uaData": { "brands": [{"brand":"Chromium","version":"131"}], "mobile": false, "platform": "Windows" },
    "rtt": [21.4, 19.8, 20.3]            // ms, three fetches of /__ab/s/ping on the same connection
  }
}
```
Every object and field is optional (absent = probe unavailable). Max decoded size 24 KB. The payload carries **no raw IP except `webrtc.publicIps`**, which the edge uses in memory only and never logs, stores or publishes.

### 15.4 Sensor page, routes, envelope, ticket
- Routes (edge, reserved `/__ab/s/*`): `GET /__ab/s/{buildId}.js` (sensor script, `Cache-Control: no-cache` + strong `ETag`; conditional requests answered 304), `POST /__ab/s/collect`, `GET /__ab/s/ping` (204, no body), `GET /__ab/s/nojs?t=<ticket>`.
- Page: neutral, no branding, `noindex`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, CSP `default-src 'none'; script-src 'nonce-{N}' 'wasm-unsafe-eval'; connect-src 'self'; frame-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'` (T-021 verifies every probe under exactly this policy in Chromium, Firefox and WebKit; any needed change is a proposed contract change). Markup: `<script id="ab-boot" type="application/json">{"t":"<ticket>","k":"<keyB64>","s":"<stunUrl or null>"}</script>` (data block, not executed) followed by `<script nonce="{N}" src="/__ab/s/{buildId}.js" integrity="<sri>" crossorigin="anonymous" defer></script>` and, in `<head>`, `<noscript><meta http-equiv="refresh" content="0;url=/__ab/s/nojs?t=<ticket>"></noscript>` plus in `<body>` `<noscript><a href="/__ab/s/nojs?t=<ticket>">Continue</a></noscript>` (JS-disabled browsers continue automatically; the no-JS path is still scored with `l3.sensor.no_js`). The sensor reads the data block, takes `tid` from the ticket's JSON part, collects, POSTs the envelope with the visitor's query string in the snapshot (the edge already stored `rawQuery`), then `location.replace(u)`. If the POST fails it retries once, then navigates to `/__ab/s/nojs?t=<ticket>&e=1` (edge: `sensor_status = error`).
- **Ticket** = `base64url(json) + "." + base64url(HMAC-SHA256(AB_TOKEN_KEY, "ab-sensor-t1|" + json))`, json `{tid, rid, lid, iph, exp}` (tid = 16 random bytes b64url; exp = issue + 60 s).
- **Envelope** (POST body, `application/json`, ≤ 32 KB): `{"v":1,"t":"<ticket>","iv":"<b64>","ct":"<b64>"}` = AES-256-GCM of the UTF-8 payload JSON, key = `HMAC-SHA256(AB_TOKEN_KEY, "ab-sensor-k1|" + tid)` (sent to the page as `k`), AAD = tid. Without WebCrypto the sensor sends `{"v":1,"t":…,"enc":"none","p":{…}}` and the edge adds `l3.sensor.no_webcrypto`. (This encryption is obfuscation against casual replay/inspection; integrity comes from the server-side ticket, single use, IP binding and cross-layer consistency.)
- **Snapshot** `ab:sensor:t:{tid}` (Redis STRING JSON, TTL 90 s, read with `GETDEL` = single use): `{rid, linkId, orgId, host, slug, rawQuery, ua, acceptLanguage, chHeaders{name:value}, enrich (country, region, timezone, asn, asnClass, isPrivate, device), attrs (device_id, ja4, ja3, h2_fp, header_fp), prior [Signal], risk1, logOdds1, ts}`. A missing/consumed snapshot, a bad ticket signature, an expired ticket or an undecryptable envelope → decoy answer + event `challenge_fail` with the signal `l3.sensor.invalid` (VetoBot). Ticket `iph` ≠ current ipHash → not a failure: attr `ip_changed=1` (signal in L5).
- Sub-resource and cookie checks (edge sets attrs for the sensor phase): `subres_js` = `seen` if this device (`__ab_id`) fetched or revalidated the sensor script within the last 120 s (Redis `ab:sensor:js:{deviceId}`, TTL 120 s), else `missing`; `cookie_persisted` = `1` if the collect request carries the `__ab_id` cookie set by the sensor page, else `0`.
- **Sensor-phase attrs** (set by the edge in `rc.Attrs` before the sensor-phase `Decide`): `sensor_status` = `ok` | `invalid` (bad/consumed ticket, undecryptable or schema-invalid payload) | `nojs` | `error` (sensor reported failure via `e=1`) | `no_webcrypto`; `subres_js` = `seen` | `missing`; `cookie_persisted` = `1` | `0`; `ip_changed` = `1` | `0`; `ja4_sensor` (JA4 of the collect connection); `tcp_rtt_ms` (when available); `device_hash`. Collectors read sensor state only from these attrs and `rc.Sensor`; the edge never emits signals itself.
- **STUN**: the edge answers RFC 5389 Binding Requests on UDP `AB_EDGE_STUN_ADDR` (default `:3478`, host port `AB_HOST_PORT_EDGE_STUN` 3478/udp). The page receives `s = "stun:<public host>:<port>"` (or null when disabled) so WebRTC srflx candidates reveal the address the browser uses for UDP — compared with the HTTP client IP (VPN/proxy that only covers TCP).
- **TCP RTT**: `transport.ConnInfo` gains `TCPRTT() (time.Duration, bool)` (Linux `TCP_INFO.tcpi_rtt` of the accepted socket; `false` elsewhere or when `AB_RTT_ENABLED=0`, the default in local compose because Docker Desktop terminates TCP itself). Attr `tcp_rtt_ms`.

### 15.5 Device hash and device history
- `device_hash = lowercase hex(HMAC-SHA256(AB_FP_HASH_KEY, canonical))[:32]`, canonical = `"v1|" + join("|", canvas.h, webgl.vendor, webgl.renderer, audio.h, fonts.h, hw.cores, hw.mem, hw.platform, screen.w, screen.h, screen.dpr, l5.tz)` with absent values as empty strings. **Completeness rule:** `device_hash` is `""` (no device identity, no device-history signals) unless `canvas.h`, `webgl.renderer` and `fonts.h` are all present — the sensor skips heavy probes near its deadline (listed in `err` as `<probe>:skipped`), and a partial hash would make one device look like many. Computed by the edge (`antibot/decision/devhist.Hash(key, *signal.SensorData) string`); stored in events as `device_hash`. Raw fingerprint components are never stored or published.
- Package `antibot/decision/devhist`: `New(rdb redis.UniversalClient, cfg Config) *Store`; `(*Store) Lookup(ctx, deviceHash, ipHash string) (History, error)`; `(*Store) Observe(ctx, deviceHash, ipHash string, verdict Verdict) error` with `Verdict` = `human|bot|unknown`, called by the edge after every sensor-phase decision. Redis: `ab:dh:{dh}` HASH `{first,last,n,human,bot}` TTL 30 d; `ab:dh:ips:{dh}` HyperLogLog of ipHashes TTL 24 h; `ab:dh:byip:{iph}` HyperLogLog of device hashes TTL 1 h; `ab:dh:flagged:{dh}` TTL 30 d when a device was decided bot with Risk ≥ 90.

### 15.6 Clearance v2
Cookie `__ab_clr` (HttpOnly, Secure, SameSite=Lax, 30 min) payload `{iph, did, dh, exp}` (did = `__ab_id` value, dh = device hash or ""). Valid iff signature OK, not expired, `iph` matches **and** `did` matches the request's device cookie. A valid clearance skips the sensor page and contributes `l7.token.clearance` as in M1. Issued only after a sensor-phase ALLOW (and after an M1 token-challenge pass when the sensor is unavailable).

### 15.7 LinkConfig additions (schema stays `"v": 1`, fields optional)
```json
"protection": { "mode": "balanced", "challengeType": "invisible", "botAction": "decoy", "decoyUrl": null,
                "sensor": "auto",                                   // auto | always | adaptive | off
                "overrides": { "weights": { "l5.tz.geo_mismatch": 0.8 }, "disabled": ["l4.webrtc.ip_mismatch"] } }
```
`sensor: auto` resolves by mode: strict → `always`, balanced → `always`, permissive → `adaptive`. `always` = sensor page for every visitor without a valid clearance (after the phase-1 exits in §15.1); `adaptive` = only when phase 1 says CHALLENGE; `off` = M1 behaviour. `challengeType: "none"` forces `off`. `overrides` map onto `engine.Policy.WeightOverrides` / `DisabledSignals`; the API validates IDs against the signal catalogue (§15.9) and weights to [−5, 5].

### 15.8 Events and analytics semantics (additive)
Decision event gains: `phase` ("request"|"sensor", default "request"), `device_hash` (""), `sensor_ms` (0; collection duration reported by the sensor), `sensor_build` (""). ClickHouse: `ALTER TABLE … ADD COLUMN IF NOT EXISTS` in `contracts/clickhouse/002_m2_sensor.sql` (the API mirrors it in its own migrations). The event `outcome` enum (§10) gains `"sensor"`.
- Request phase: `event_type = "decision"`, `phase = "request"`, `action` = phase-1 engine action, `outcome = "sensor"` when the sensor page was served.
- Sensor phase: same `request_id`; `event_type = "challenge_pass"` when the visitor was sent to the destination/targeted URL, `"challenge_fail"` when sent to the decoy; `phase = "sensor"`; risk/signals = the sensor-phase decision (prior + new signals).
- Analytics definitions (API): **clicks** = request-phase events (unchanged). **Final verdict** of a request = its sensor-phase event if one exists, else its request-phase event. **human / bots / category** use the final verdict. **unresolved** = request-phase `outcome = "sensor"` with no sensor-phase event after 60 s (did not run the sensor: no JS, abandoned, or a non-browser client) — reported separately, counted neither human nor bot. **challenged** = request-phase `action = "CHALLENGE"` (the ambiguous band), so routine sensor checks of low-risk visitors are not "challenged". `totals` gains `unresolved` and `sensorChecked`.

### 15.9 Signal catalogue
`contracts/signal-catalog.json` = every registered `Def` `{id, layer, defaultWeight, category, description, veto: "none"|"allow"|"bot"}` sorted by ID, generated by `go run ./decision/cmd/catalog > contracts/signal-catalog.json`; a Go test fails when the file is out of date. The API serves it (`GET /v1/signals`) and validates overrides against it; the dashboard uses it for labels and the override editor.

New signal IDs (collectors may add more; weights are starting points, calibrated in the M2 matrix):

| Collector (phase) | Signal IDs |
|---|---|
| `signals/l2session` (sensor) | `l2.subres.script_missing`, `l2.cookie.not_persisted` |
| `signals/l3browser` (sensor) | `l3.auto.webdriver` (VetoBot), `l3.auto.globals` (VetoBot for framework-specific globals), `l3.auto.cdp`, `l3.tamper.native`, `l3.headless.artifacts`, `l3.iframe.inconsistent`, `l3.wasm.anomaly`, `l3.sensor.no_js`, `l3.sensor.no_webcrypto`, `l3.sensor.invalid` (VetoBot, from `sensor_status = invalid`), `l3.sensor.incomplete` |
| `signals/l4device` (sensor) | `l4.gpu.software_renderer`, `l4.canvas.noise`, `l4.hw.implausible`, `l4.fonts.platform_mismatch`, `l4.webrtc.ip_mismatch` |
| `signals/l4history` (sensor; uses `devhist`) | `l4.device.many_ips`, `l4.device.ip_crowded`, `l4.device.bad_history`, `l4.device.good_history` (trust, −) |
| `signals/l5consistency` (sensor) | `l5.tz.geo_mismatch`, `l5.lang.header_mismatch`, `l5.lang.geo_mismatch`, `l5.ua.js_mismatch`, `l5.platform.impossible`, `l5.tls.sensor_mismatch`, `l5.ip.changed`, `l5.rtt.proxy_chain` |

**False-positive guardrail (extends §7):** privacy browsers (Brave farbling, Firefox resistFingerprinting/Tor-like letterboxing, Safari's advanced fingerprinting protection), in-app WebViews, corporate VPNs, travellers (timezone ≠ IP country), multilingual users, remote-desktop/VM users and accessibility tools must not, from any single L3–L5 signal, cross the balanced Bot threshold. Only unambiguous automation evidence (webdriver flag, framework globals, invalid sensor envelope) may veto.

### 15.10 API additions (OpenAPI is authoritative; all additive)
- **API keys**: `GET/POST /api-keys`, `DELETE /api-keys/{id}`; key format `ab_<8-char prefix>_<32-char secret>` shown once, stored as SHA-256; scopes `links:read`, `links:write`, `analytics:read`, `whitelist:write`; `Authorization: Bearer <key>` accepted on every non-auth route within its scopes; per-key rate limit; audit-logged; `lastUsedAt`.
- **TOTP 2FA**: `POST /auth/totp/setup` → `{secret, otpauthUrl, qrSvg}`; `POST /auth/totp/enable {code}` → `{recoveryCodes[10]}`; `POST /auth/totp/disable {code}`; login with TOTP enabled returns `{"totpRequired": true, "loginTicket": "…"}` and completes with `POST /auth/login/totp {loginTicket, code | recoveryCode}`. RFC 6238, SHA-1, 6 digits, 30 s, ±1 step, replay of the same step refused.
- **Members**: `GET /org/members`, `POST /org/members {email, name, role}` → `{member, inviteUrl}` (single-use invite link, 72 h, shown once; no e-mail sending), `POST /auth/accept-invite {token, password, name}`, `PATCH /org/members/{userId} {role}`, `DELETE /org/members/{userId}`; an org always keeps ≥ 1 owner.
- **Platform admin**: `users.platformRole` (`"admin"` | null), granted by `AB_PLATFORM_ADMIN_EMAILS` (comma list) at startup/seed; `GET /admin/abuse/reports`, `PATCH /admin/abuse/reports/{id}` (incl. `disabled_abuse` takedown of the reported link in any org); `GET /auth/me` returns `platformRole`.
- **Detection**: `GET /signals` (catalogue); `GET /analytics/signals?from&to&linkId` → `[{signalId, layer, hits, hitRate, avgPoints, byAction{}}]`; `POST /analytics/labels {requestId, label: "human"|"bot", note?}` (manual ground truth) → ClickHouse `antibot.decision_labels`; Link `protection.sensor` / `protection.overrides`.

### 15.11 ML-ready data
ClickHouse `antibot.decision_labels (request_id String, org_id String, ts DateTime64(3), label LowCardinality(String), source LowCardinality(String), note String)`, sources `manual` (API), `harness` (dev ground truth), later `honeypot`/`conversion` (M3). `ml/export_dataset.py` exports `features` + label joins to Parquet for M3 training.

### 15.12 Environment additions
`AB_FP_HASH_KEY` (device-hash HMAC key; bootstrap generates) · `AB_SENSOR_DIR` (sensor bundle dir with `manifest.json`; default `/app/sensor` in the edge image, `./sensor/dist` locally) · `AB_EDGE_STUN_ADDR` (`:3478`, empty = off) · `AB_HOST_PORT_EDGE_STUN` (3478, udp) · `AB_RTT_ENABLED` (0 in local compose) · `AB_PLATFORM_ADMIN_EMAILS`.
Sensor bundle: `sensor/dist/manifest.json` `{"buildId": "…", "file": "sensor.<buildId>.js", "sri": "sha384-…", "schemaVersion": 1, "createdAt": "…"}`; each build is minified and obfuscated with a per-build seed so two builds are never byte-identical (per-request polymorphism is M3).

### 15.13 Dev hooks added in M2 (refused unless `AB_ENV=dev` and `AB_DEV_TRUST_TEST_HEADERS=1`)
- `GET /__ab/dev/as-ip?ip=<ip>&next=<path>` sets the cookie `__ab_test_ip=<ip>` (session cookie, HttpOnly) and redirects (302) to `next` (same-origin path only). The edge treats this cookie exactly like the `X-AB-Test-Client-IP` header (header wins if both are present). Purpose: a **normally launched** browser (no automation flags, which the sensor would now detect) can be given a simulated client IP by the harness. `GET /__ab/dev/as-ip?clear=1` removes it.
- The dev decisions ring buffer (`/__ab/dev/decisions`) entries gain `phase`, `deviceHash`, `sensorMs` and the sensor-phase entry carries the same `requestId` as its request-phase entry.
- The harness recognises the sensor page by the script URL prefix `/__ab/s/` in the HTML (no separate marker).

### 15.14 Additions made during M2 integration (T-027a/T-027b)
- `signal.InlineCollector` (`Inline() bool`) / `signal.IsInline`: collectors without I/O run synchronously with no timeout, so CPU starvation can never degrade them into a fail-open; I/O collectors keep `CollectorTimeout`; `engine.Config.SensorCollectorTimeout` (`AB_DECISION_SENSOR_TIMEOUT_MS`, default 50) applies to I/O collectors in the sensor phase. `engine.EffectiveThresholds` / `DegradeMargin` exported for the edge's degraded paths.
- `contract.SensorSnapshot.Features`: phase-1 feature values carried into the sensor phase (ML vector completeness).
- Sensor payload optional `perf` `{boot, probes{name: ms}, enc, post}` (`signal.SensorData.Perf`); dev decisions show it; metric `ab_sensor_client_ms`.
- WebRTC/STUN runs only when phase-1 risk ≥ the link's Challenge threshold (bootstrap `s` is null otherwise); sensor collection cap 350 ms (ends earlier when the essential probes are in).
- `server.RiskObserver` (optional) lets device history flag bot devices decided at Risk ≥ 90.
- Header-order profiles gain the legitimate same-origin-redirect variant `h2_redirect`.
- M2 results that shape M3 (`docs/reports/m2-report.md`): headed stealth frameworks and anti-detect browsers sit at risk 17–73 with `l3.auto.cdp` as the main evidence; device-hash completeness is 7 % within the 350 ms cap on the dev host; cold page→redirect p50 is 638 ms.

---

## 16. Milestone 3 contracts — behaviour, challenges, deception, ML  [supervisor, final for M3]

Everything is **additive** and every new feature is per-link or per-env opt-in, so an M2 link behaves exactly as in M2 unless its config changes. M3 also carries three M2 follow-ups: (a) `scripts/check.sh` is window-free by default (headed browser suites only with `AB_CHECK_BROWSER=1`; root `npm test` never opens a window); (b) `scripts/bootstrap.sh` upgrades an existing M1/M2 stack in place (infra containers with legacy names, no data loss, no manual steps); (c) sensor performance: device-hash completeness ≥ 60 % and cold page→redirect p50 < 500 ms for normally launched desktop Edge/Chrome (heavy probes off the critical path, WebRTC after the critical probes).

### 16.1 Phases and the escalation ladder
`signal.Phase` gains `PhaseChallenge = "challenge"` (PoW / puzzle verification) and `PhaseBeacon = "beacon"` (post-hoc landing-page behaviour). `PhasedCollector` semantics are unchanged (a collector runs only in the phases it lists). Prior signals: challenge phase ← sensor-phase signals (or request-phase signals when the challenge was entered from the request phase); beacon phase ← the final verdict's signals are **not** replayed (the beacon scores behaviour only and never changes a redirect).

Ladder (strict/balanced; permissive never gets an interactive challenge — guardrail 1):
1. Request phase CHALLENGE with the sensor off/unavailable → `challengeType` decides: `invisible` (M1 token page), `pow` / `interactive` → PoW page directly.
2. Sensor phase CHALLENGE → `invisible`/`none`: ALLOW (M2 fail-open, unchanged); `pow`: answer `{"u": "/__ab/c/p?t=<powTicket>"}`; `interactive`: as `pow` (the puzzle comes after PoW).
2a. **Escalation floor** (sensor phase, strict/balanced only, added after the M2 headed batch): when the sensor-phase action would be ALLOW but a signal in `Policy.EscalateOn` fired with points > 0, the action becomes CHALLENGE (risk and contributions unchanged; `Decision.EscalatedBy` = that signal ID, and a reason `escalated by <id>` is added) and step 2 applies — so it only adds friction for `challengeType` `pow`/`interactive`; for `invisible`/`none` it stays a fail-open ALLOW. Default `EscalateOn` = `["l3.auto.cdp"]` for strict/balanced, empty for permissive; env `AB_ESCALATE_ON` (comma-separated signal IDs, `""` disables) overrides the default for strict/balanced. A veto, a whitelist or a BOT/DECEIVE action is never changed. Rationale (M2 report §6): `l3.auto.cdp` fired on 0 of 827 real-browser runs and on every stealth framework/anti-detect run, which sit at risk 17–35 (below Challenge); a false escalation costs a human one PoW, never a block. `l3.tamper.native` is a candidate only after T-042 measures it on humans with extensions.
3. Challenge phase (`POST /__ab/c/verify`) re-scores prior + `l7.pow.*` + `l6.*` (input during the wait): ALLOW → destination + clearance v2; bot → decoy; still CHALLENGE → puzzle if `challengeType = interactive` **and** `AB_INTERACTIVE_ENABLED=1` **and** mode ≠ permissive, else ALLOW (the visitor paid the cost; fail-open on ambiguity).
4. Puzzle verify (`POST /__ab/c/puzzle`) → phase challenge again with `l7.puzzle.*`; ALLOW / bot as above; still ambiguous → ALLOW.
**Solving PoW is not evidence of a human** (real-browser bots solve it): `l7.pow.solved` has weight 0 and is informational; PoW is a cost and rate gate, failing or faking it is evidence.
API default for **new** links without `challengeType`: `pow` for strict/balanced, `invisible` for permissive. Stored links keep their explicit value.

### 16.2 Behaviour (L6)
Sources: the sensor page (every run, usually sparse), the PoW/puzzle pages (wait time 0.3–1.5 s, the puzzle has a full drag trajectory), and the opt-in landing beacon (§16.6). **Absence of input is never suspicious on its own** (keyboard/screen-reader users, quick taps, mobile).
Payload object `l6` (optional, aggregates only — never raw coordinates, never key values, never target element text):
```json
"l6": { "durMs": 820,
  "events": { "n": 14, "trusted": 14, "untrusted": 0, "types": ["pointermove","pointerdown","pointerup","click"] },
  "seq":    { "ok": true, "firstType": "pointermove", "violations": 0 },
  "pointer":{ "n": 11, "pathLen": 412.5, "straightness": 0.83, "speedCv": 0.61, "accelCv": 1.2, "jerk": 0.4,
              "curvatureEntropy": 2.1, "overshoots": 1, "teleports": 0, "idleMs": 310, "coalesced": 3.4 },
  "clicks": { "n": 1, "centerDist": [0.21], "dwellMs": [96] },
  "keys":   { "n": 0, "dwellCv": 0, "flightCv": 0, "corrections": 0 },
  "scroll": { "n": 0, "deltaCv": 0, "inertial": false },
  "motion": { "available": false, "samples": 0, "noise": 0 },
  "touch":  { "n": 0, "radiusVar": 0, "forceVar": 0 },
  "drag":   { "n": 0, "pathLen": 0, "straightness": 0, "speedCv": 0, "overshoots": 0, "durMs": 0 } }
```
`centerDist` = distance of each click from the target's centre / half its diagonal (0 = exact centre), at most 10 entries; `coalesced` = mean `getCoalescedEvents()` length (synthetic CDP moves are usually 1). One reusable module (`sensor/src/behavior/`) feeds the sensor payload, the challenge pages and the beacon. Collector `signals/l6behavior` (phases sensor, challenge, beacon; inline). `l6.events.untrusted` is ignored in the beacon phase (operator page scripts may dispatch events).

### 16.3 L7 challenges, device key, polymorphism, PAT, Web Bot Auth
**Edge routes** (reserved): `GET /__ab/c/p?t=` (PoW page), `GET /__ab/c/{buildId}.js` (challenge script), `GET /__ab/c/{buildId}.worker.js` (PoW worker, WASM inlined), `POST /__ab/c/verify`, `GET /__ab/c/z?t=` (puzzle page), `GET /__ab/c/z.png?t=` (puzzle image), `POST /__ab/c/puzzle`.
Challenge page CSP: `default-src 'none'; script-src 'nonce-{N}'; worker-src 'self'; connect-src 'self'; img-src 'self'; style-src 'nonce-{N}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`; the worker script response carries its own `Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'`. No Worker (or blocked) → the solver runs on the main thread in ≤ 16 ms slices. Pages are neutral, unbranded, `noindex`, `no-store`, accessible (visible "Checking your browser…" text, `prefers-reduced-motion` respected; the puzzle has a keyboard alternative and an accessible fallback link to an extra PoW round).

**PoW**: ticket = sensor-ticket format with domain `"ab-pow-t1|"`, json `{cid, rid, lid, iph, exp (issue + 120 s), alg, bits, seed}` (cid = 16 random bytes b64url, seed = 16 random bytes, b64url in the ticket; the hash input uses the raw decoded bytes). Snapshot `ab:pow:{cid}` (Redis STRING JSON, TTL 120 s, `GETDEL` single use) = the sensor snapshot fields (§15.4) + `prior` (sensor-phase signals) + `risk2`, `logOdds2`, `issuedMs`, `from` (`"request"`|`"sensor"`).
- `alg: "sha256"` (default): find a uint64 nonce (8 bytes little-endian) such that `SHA-256("ab-pow-1|" ‖ seed ‖ nonce)` has ≥ `bits` leading zero bits. Bits from risk: `bits = minBits + round((risk − Challenge) / (Bot − Challenge) × (maxBits − minBits))`, clamped; `AB_POW_SHA_BITS=17-21` (target 0.3–1.5 s on a median phone). Verify = one hash.
- `alg: "argon2id"` (`AB_POW_ALG=argon2id`): `argon2id(pwd = seed ‖ nonce, salt = seed, t=1, m=1024 KiB, p=1, len=32)` with ≥ `bits` leading zero bits, `AB_POW_ARGON_BITS=3-6`; server verify ≤ 5 ms.
- Verify body (`application/json`, ≤ 16 KB): `{"v":1,"t":"<powTicket>","n":"<nonce: the 8 little-endian bytes as 16 lowercase hex chars>","ms":<client solve ms>,"h":<hashes tried>,"l6":{…}}` → `{"u":"<url>"}`. Edge attrs for the challenge phase: `pow_status` = `solved`|`failed` (wrong nonce, bad/expired/consumed ticket)|`missing`, `pow_bits`, `pow_alg`, `pow_elapsed_ms` (server: issue → verify), `pow_client_ms`. A bad or consumed ticket → decoy + `challenge_fail` with `l7.pow.failed`.

**Device key**: the sensor keeps one non-extractable ECDSA P-256 key pair per browser profile in IndexedDB (database `ab`, store `k`, edge origin; created on first run; the key never leaves WebCrypto). Payload `key: {"kid": "<22 chars>", "jwk": {"kty":"EC","crv":"P-256","x":"…","y":"…"}, "sig": "<b64url P1363 r‖s>"}`, `sig` = ECDSA-SHA-256 over UTF-8 `"ab-key-1|" + tid`; `kid` = first 22 chars of b64url(SHA-256(RFC 7638 thumbprint input of the public JWK)). Absent (no IndexedDB/WebCrypto, private mode) = neutral. Edge attrs: `key_status` = `ok`|`invalid` (thumbprint ≠ kid or bad signature)|`absent`, `kid`. Key history `antibot/decision/keyhist` (same shape as `devhist`): `ab:kh:{kid}` HASH `{first, last, n, days, human, bot}` TTL 90 d, `ab:kh:dh:{kid}` HLL of device hashes TTL 24 h, `ab:kh:ua:{kid}` HLL of UA families TTL 24 h; `Observe` after every sensor/challenge-phase decision. The kid is a pseudonymous persistent identifier (disclosed in `sensor/PROBES.md` and the privacy-notice template; removed with the site's data). It provides device continuity that low-entropy fingerprints (iOS Safari) cannot: `l7.key.continuity` replaces `l4.device.good_history` where the hash is low-entropy. Clearance stays v2 (no key proof on the no-JS fast path).

**Polymorphic sensor**: each build emits `AB_SENSOR_VARIANTS` variants (default 64; build arg). A variant has its own obfuscation seed, its own **field-name map** (every payload key path renamed) and a small **bytecode VM** program that computes `vm.tok = b64url(F_variant(tid, SHA-256(canonical payload JSON)))[:22]`. Manifest v2: `{"buildId", "schemaVersion": 2, "createdAt", "file", "sri", "variants": [{"id": 0, "file": "sensor.<buildId>.<id>.js", "sri": "sha384-…"}], "beacon": {"file": "beacon.<buildId>.js", "sri": "…"}, "challenge": {"file": "challenge.<buildId>.js", "sri": "…", "worker": "pow.<buildId>.worker.js", "workerSri": "…"}}` plus server-only `variants/<id>.json` `{map, program}` (never served). The edge picks a variant uniformly per sensor page, puts `var` in the ticket json, serves `/__ab/s/{buildId}.{id}.js`, maps the decoded payload keys back, then validates and checks `vm: {"var": <id>, "tok": "…"}`. Wrong variant, unknown keys after mapping or a bad token → `sensor_status = invalid` (`l3.sensor.invalid`, VetoBot). A manifest without `variants` = M2 behaviour (single bundle).

**Private Access Tokens / Privacy Pass** (RFC 9577, token type 0x0002 blind RSA RFC 9474/9578): only when `AB_PAT_ISSUERS` is set (JSON list `[{"name","issuerName","tokenKey": "<b64url SPKI>"}]`). The sensor page loads `GET /__ab/s/pat?t=<ticket>` (an `<img>`); the edge answers `401` + `WWW-Authenticate: PrivateToken challenge="<b64url TokenChallenge>", token-key="<b64url>"` per issuer; a client that supports PAT retries with `Authorization: PrivateToken token="…"`; the edge verifies the signature and the challenge digest and sets `ab:pat:{tid}` (TTL 90 s) → attr `pat = valid` at collect. Package `antibot/decision/pat` with an in-repo test issuer (`pat/testissuer`) for tests.

**Web Bot Auth** (RFC 9421 HTTP Message Signatures with `Signature-Agent` and the `web-bot-auth` tag): collector `signals/l7botauth` (request phase, I/O) verifies Ed25519 signatures over at least `@authority` (+ `signature-agent` when present), `created`/`expires` within ±60 s, against the agent's key directory `https://<agent host>/.well-known/http-message-signatures-directory` (JWKS; fetched in the background with a 2 s timeout and cached in `ab:botauth:dir:{host}` for the `Cache-Control` max-age clamped to 5 min–24 h; a cache miss never blocks the request: it is evaluated unsigned and the next request uses the cache; `AB_BOTAUTH_FETCH=0` disables fetching). Valid signature from a host in `AB_BOTAUTH_TRUSTED` (comma list, default empty) → `l7.botauth.verified` (VetoAllow, `verified_agent`, attr `agent`); valid from any other host → `l7.botauth.declared` (an honest, self-identified bot); present but invalid → `l7.botauth.invalid`.

### 16.4 L8 navigation, honeypots, canaries, generated decoys
- **Navigation** (`signals/l8nav`, request phase, I/O): Redis `ab:nav:d:{deviceId}` and `ab:nav:i:{ipHash}` ZSET (score = ts ms, member = `slugHash:rid`), TTL 10 min, trimmed to 200; `ab:nav:404:{ipHash}` counter (TTL 10 min, incremented on `not_found`). Signals `l8.nav.enumeration` (many distinct slugs and/or 404 probes in a short window), `l8.nav.uniform_timing` (≥ 6 requests with inter-arrival CV < 0.1), `l8.nav.link_burst` (one device hitting many links of one org within seconds). Thresholds are collector constants, documented in the catalogue description. Shared IPs: IP-keyed signals are halved for `asnClass` mobile/CGNAT (same rule spirit as §9 flags).
- **Honeypots**: every sensor and challenge page contains hidden anchors (`display:none`, off-screen 1×1, `aria-hidden="true"`, `tabindex="-1"`, `rel="nofollow"`) to `/__ab/hp/<token>`, token = `b64url(json{rid,iph,ts}) + "." + b64url(HMAC-SHA256(AB_TOKEN_KEY, "ab-hp-1|"+json))[:16]`. A hit answers a plain 200 page (no tell), emits `event_type = "honeypot"` (same `request_id`) and sets `ab:hp:d:{deviceId}` / `ab:hp:k:{kid}` (TTL 24 h) and `ab:hp:i:{ipHash}` (only for datacenter/hosting, or residential after ≥ 2 distinct devices — §9 rule; never mobile/CGNAT/private). Later requests/phases of that device/key/IP get `l8.honeypot.hit` (VetoBot). Whitelisted and verified agents are exempt from flags.
- **Canary links**: link flag `canary: true` (meant to be hidden on the operator's site). Every request-phase click (except whitelist/VetoAllow) → `l8.canary.hit` (VetoBot) + the same device/IP flags as a honeypot hit.
- **Generated decoys**: when the decoy resolution (§10) finds no link/domain/org decoy URL and `AB_DECOY_GENERATED=1` (default), the bot action redirects to `/__ab/d/<seed>` instead of `AB_DEFAULT_DECOY_URL`: a plausible `noindex` page from generic templates (catalogue, listing, search results, article), deterministic per seed, no external resources, no brand imitation, internal links to further `/__ab/d/<seed'>` pages (a maze). Requests to `/__ab/d/*` emit `outcome = "decoy"` events and set `l8.decoy.followed` for that device (VetoBot on later requests).

### 16.5 ML scoring
- **Training** (`ml/`, Python 3.12): dataset = the M2 Parquet export (features + final verdict + labels); labels: `harness` and `manual` ground truth; weak labels `honeypot`/`canary` ⇒ bot, `conversion` (human final verdict + converted) ⇒ human; time-based split; XGBoost (`binary:logistic`, ≤ 200 trees, depth ≤ 6, feature list frozen in `ml/features.json`); probability calibration; evaluation report (ROC/PR, human FP at the deployed thresholds, per-category recall, comparison with the rule score alone); exports `model.json` (XGBoost JSON) **and** `model.onnx`, plus `golden.jsonl` (inputs + ONNX Runtime outputs) for parity.
- **Inference**: package `antibot/decision/model` — pure-Go evaluator of the XGBoost JSON (no cgo) implementing `engine.Model`; missing features follow XGBoost's default direction; parity with ONNX Runtime on `golden.jsonl` max |Δ| < 1e-5; `Predict` < 20 µs for 200 trees. Output = log-odds adjustment `clamp(logit(p) − z_rule, −3, +3)` added at §6.1 step 6, shown in explanations as the contribution `ml.model`.
- **Engine contract**: `Policy.ModelMode` (`"off"`|`"shadow"`|`"active"`, "" = off); `Decision.ModelLogOdds float64`, `ModelVersion string`, `ModelApplied bool`. Shadow = computed and logged, not added to z.
- **Model directory** (T-035, authoritative in `ml/README.md`): `AB_MODEL_DIR/<version>/{model.json, model.onnx, meta.json, golden.jsonl, report.md, metrics.json}`, version `YYYYMMDD-HHMM-<sha256(model.json)[:7]>`; calibration is baked into the model files; `meta.json.deployable` = human FP at the balanced Challenge threshold ≤ 1 % with ≥ 50 test humans.
- **Registry**: models in `AB_MODEL_DIR` (`/app/models` in the edge image, volume `models`), `ab:model:active` (Redis STRING JSON `{version, sha256, file, mode: "shadow"|"active", activeOrgs: [orgId]}`; orgs not in `activeOrgs` run shadow when mode = active; an empty or omitted `activeOrgs` means every org is active), change notification on channel `ab:config:events` `{"type":"model.changed"}`; the edge verifies `sha256` before swapping atomically; a bad model is refused and the old one stays (metric `ab_model_load_errors_total`).

### 16.6 Click id, beacon, conversions, alerts
- **Click id**: link `tracking: {"clickId": false, "clickIdParam": "ab_cid", "beacon": false}`. When `clickId` or `beacon` is on, destination redirects carry `<clickIdParam>=<cid>`, cid = `b64url(rid) + "." + b64url(HMAC-SHA256(AB_TOKEN_KEY, "ab-cid-1|"+rid))[:16]`; the edge writes `ab:cid:{rid}` (Redis STRING JSON `{lid, org, dh, kid, did, iph, destHost, ts}`, TTL 7 d). Never added to decoy URLs.
- **Beacon**: `GET /__ab/b.js` (public, `Cache-Control: public, max-age=3600`, CORS `*`) for the operator's landing pages; it reads the cid from the URL, records §16.2 behaviour for ≤ 30 s or until `pagehide`, and sends one `navigator.sendBeacon` (`text/plain`, no cookies) to `POST /__ab/b/collect` `{"v":1,"cid":"…","l6":{…},"nav":{"views":1,"dwellMs":4200,"visible":true}}` (≤ 8 KB). The edge verifies the cid, requires the `Origin` host (when present) to equal `destHost`, accepts one beacon per cid, runs `Decide` in `PhaseBeacon` and emits `event_type = "behavior"`, `phase = "beacon"` (same `request_id`; risk = the behaviour score). Post-hoc only: device/key history and labels are updated, the redirect already happened. 204 always (no oracle).
- **Conversions**: pixel `GET /__ab/px?cid=…&v=<value>&c=<currency>&id=<conversionId>` (edge, 1×1 GIF, 200 always) and server postback `POST /v1/conversions {clickId, value?, currency?, conversionId?, ts?}` (API key scope `conversions:write`). Both publish `ConversionEvent {event_id, ts, org_id, link_id, request_id, conversion_id, value, currency, source: "pixel"|"postback"}` on NATS `ab.events.conversion.v1` → ingest → ClickHouse `antibot.conversions` (ReplacingMergeTree, dedupe key `(org_id, request_id, conversion_id)`). Analytics join conversions to the request's final verdict (conversion rate human vs bot; bot conversions ⇒ fraud signal/alert).
- **Alerts** (API worker, every 60 s, on rollups): rule types `bot_rate_spike`, `traffic_spike`, `new_asn_flood`, `honeypot_hits`, `canary_hits`, `challenge_fail_spike`, `credential_stuffing`, `verified_agent_drop`, `bot_conversions`; per rule: threshold JSON, window, cooldown, enabled, channel ids. Channels per org: `webhook` (`POST` JSON, header `X-Antibot-Signature: t=<unix>,v1=<hex HMAC-SHA256(secret, t + "." + body)>`, 3 retries with exponential backoff, 5 s timeout, HTTPS only except `localhost` in dev) and `telegram` (operator bot token + chat id; `sendMessage`). Secrets encrypted at rest like TOTP secrets. Payloads carry no IPs/UAs/PII (link, counts, ASN, ipHash). Test-send endpoint; delivery history.

### 16.7 Credential abuse
- **Platform login** (API): failed-login velocity per account and per ipHash across accounts, **password spray** (one password used against ≥ 5 accounts in 1 h: the API keeps `HMAC(spray key derived from AB_SESSION_SECRET, password)[:8 bytes]` counters in Redis, TTL 1 h, never the password), lockouts as in M2; **breached passwords**: on every password set (signup, invite accept, change) the API queries the HIBP k-anonymity range API (`GET https://api.pwnedpasswords.com/range/<first 5 hex of SHA-1>`, header `Add-Padding: true`; only those 5 hex characters leave the system) and refuses breached passwords with 400 `breached_password`; `AB_HIBP_ENABLED` (1 in production, 0 in the dev `.env`, tests use a fake). Network errors fail open (password accepted, logged).
- **Operator logins**: `POST /v1/risk/login` (API key scope `risk:write`) `{username, ip? | ipHash?, outcome: "attempt"|"success"|"failure", passwordFingerprint?, deviceId?, userAgent?}` → `{risk, flags: ["stuffing"|"spray"|"velocity"|"new_device"…], action: "allow"|"challenge"|"block", requestId}`. `username` is HMAC'd per org on arrival and never stored raw; `passwordFingerprint` is an opaque operator-side keyed hash (documented; never a raw password). Events `LoginRiskEvent` on NATS `ab.events.login.v1` → ClickHouse `antibot.login_risk_events`; alerts rule `credential_stuffing`.

**Platform-login events** (T-038): `LoginRiskEvent` has no `source` field; events from the platform's own login use `org_id = "_platform"`, events from `POST /v1/risk/login` carry the caller's org.

### 16.8 Contract additions summary
- **Sensor payload** (schema stays `"v": 1`; all optional): `l6` (§16.2), `key` (§16.3), `vm` (§16.3). Max decoded size 32 KB.
- **Go** (`decision/signal`): `PhaseChallenge`, `PhaseBeacon`; `SensorData.L6 *Behavior`, `.Key *DeviceKey`, `.VM *VMToken`; `BeaconData {L6 *Behavior, Nav *BeaconNav}` and `RequestContext.Beacon *BeaconData` (beacon phase); `RequestContext.Behavior *Behavior` = the L6 data of the **current** phase whatever its source (sensor payload `l6`, PoW/puzzle verify body `l6`, beacon `l6`) — set by the edge, the only field `signals/l6behavior` reads. Attrs (set by the edge): challenge phase `pow_status`, `pow_bits`, `pow_alg`, `pow_elapsed_ms`, `pow_client_ms`, `puzzle_status` (`solved`|`failed`|`missing`), `puzzle_ms`; sensor/challenge phases `key_status`, `kid`, `pat`, `variant`; request phase `canary` (`1` for a canary link). Honeypot/decoy flags are **not** attrs: `signals/l8trap` reads `ab:hp:*` / `ab:decoy:d:*` itself (I/O collector, all phases) using deviceId, kid and ipHash; the edge only writes those keys. `engine`: `Policy.ModelMode`, `Decision.ModelLogOdds/ModelVersion/ModelApplied`; `Policy.EscalateOn []string` and `Decision.EscalatedBy string` (§16.1 step 2a; not stored in the decision event — visible in the dev decisions ring and the metric `ab_escalated_total{signal}`).
- **LinkConfig** (`"v": 1`, optional): `protection.challengeType` adds `pow`|`interactive` semantics (§16.1); `tracking {clickId, clickIdParam, beacon}`; `canary` (bool).
- **Decision event**: `phase` adds `challenge`|`beacon`; `event_type` adds `behavior`|`honeypot`; `outcome` adds `pow`|`puzzle` (challenge page served); new fields `kid` (""), `model_log_odds` (0), `model_version` (""), `model_applied` (false), `pow_ms` (0), `variant` (−1 = none). ClickHouse `contracts/clickhouse/003_m3.sql` (ADD COLUMN IF NOT EXISTS + tables `conversions`, `login_risk_events`); the API mirrors it as `005_m3.sql`, which is what upgrades an existing database (ClickHouse init SQL only runs on a fresh volume). Go `DecisionEvent.Variant` is `*int` (nil = none); ingest stores −1 for nil.
- **Analytics semantics**: final verdict of a request = its latest phase event by phase order challenge > sensor > request (`behavior`/`honeypot` events never change it). `unresolved` adds "challenge page served (`outcome` pow|puzzle) and no challenge-phase event after 120 s". New: `challengePassRate` (PoW/puzzle), `clickQuality` (beacon behaviour score distribution of human-verdict clicks), conversion rate by final verdict, honeypot/canary hits.
- **Redis**: `ab:pow:{cid}`, `ab:kh:*`, `ab:pat:{tid}`, `ab:botauth:dir:{host}`, `ab:nav:*`, `ab:hp:*`, `ab:decoy:d:{deviceId}`, `ab:cid:{rid}`, `ab:cid:seen:{rid}` (beacon once, TTL 7 d), `ab:model:active`, spray/velocity counters `ab:login:*`.
- **API** (OpenAPI authoritative; additive): link `tracking`, `canary`, challengeType defaults; `POST /conversions`; `GET /analytics/conversions`; `POST /risk/login`; `GET /analytics/login-risk`; `GET/POST/PATCH/DELETE /alerts/rules`, `/alerts/channels`, `POST /alerts/channels/{id}/test`, `GET /alerts/events`; `GET /models`, `POST /models/{version}/activate {mode, activeOrgs?}`, `GET /models/{version}/shadow-metrics` (platform admin only; models are global). New API key scopes `conversions:write`, `risk:write`, `alerts:write`.
- **Dashboard**: link form (challenge type incl. PoW/interactive, canary, tracking + beacon snippet), Conversions, Alerts (rules, channels, test-send, history), Credential abuse (login risk), Models (platform admin: shadow vs active metrics, activate), "Why?" shows the challenge phase, L6–L8 and `ml.model`.
- **Env**: `AB_POW_ALG`, `AB_POW_SHA_BITS`, `AB_POW_ARGON_BITS`, `AB_INTERACTIVE_ENABLED` (0), `AB_SENSOR_VARIANTS` (build, 64), `AB_PAT_ISSUERS` (empty), `AB_BOTAUTH_TRUSTED` (empty), `AB_BOTAUTH_FETCH` (1), `AB_DECOY_GENERATED` (1), `AB_MODEL_DIR`, `AB_HIBP_ENABLED`, `AB_ESCALATE_ON` (unset = mode default, §16.1 step 2a), `AB_CHECK_BROWSER` (check.sh only).

### 16.9 New signal IDs (starting weights; calibrated in the M3 matrix)
| Collector (phases) | Signal ID (weight, veto) |
|---|---|
| `signals/l6behavior` (sensor, challenge, beacon; inline) | `l6.events.untrusted` (3.0; not in beacon), `l6.seq.impossible` (2.0), `l6.pointer.linear` (1.5), `l6.pointer.teleport` (1.2), `l6.pointer.uncoalesced` (0.8), `l6.click.centered` (1.0), `l6.keys.uniform` (1.5), `l6.motion.static` (1.2), `l6.drag.robotic` (2.5, puzzle only), `l6.input.natural` (−1.0, trust) |
| `signals/l7challenge` (challenge, sensor; inline) | `l7.pow.solved` (0), `l7.pow.failed` (3.0), `l7.pow.too_fast` (2.0), `l7.puzzle.solved` (−1.0), `l7.puzzle.failed` (2.5), `l7.key.invalid` (VetoBot), `l7.pat.valid` (−1.5) |
| `signals/l7keyhist` (sensor, challenge; I/O, uses `keyhist`) | `l7.key.continuity` (−1.2, trust), `l7.key.bad_history` (2.0), `l7.key.fp_drift` (2.0: one kid with ≥ 3 device hashes or ≥ 2 UA families in 24 h — anti-detect profiles rotating fingerprints) |
| `signals/l7botauth` (request; I/O) | `l7.botauth.verified` (VetoAllow, verified_agent), `l7.botauth.declared` (3.0, automation_tool), `l7.botauth.invalid` (2.5) |
| `signals/l8nav` (request; I/O) | `l8.nav.enumeration` (2.5), `l8.nav.uniform_timing` (1.5), `l8.nav.link_burst` (1.5), `l8.nav.funnel_skip` (1.0, beacon) |
| `signals/l8trap` (all phases; I/O) | `l8.honeypot.hit` (VetoBot), `l8.canary.hit` (VetoBot), `l8.decoy.followed` (VetoBot) |

**FP guardrails for M3** (extend §7 and §15.9): no single L6 signal may cross the balanced Bot threshold for a real human (accessibility tools, keyboard-only, touch, remote desktop, very fast or very slow users); PoW difficulty must stay ≤ 1.5 s p95 on a median phone; the puzzle is never shown in permissive and always has an accessible alternative; honeypot anchors must be invisible to sighted, screen-reader and keyboard users alike; credential-abuse flags never lock a platform account permanently.

## 17. Milestone 4 contracts — transport, TLS automation, pooling, observability, deployment, scale, security  [supervisor, M4]
Read §1–16 first. Everything here is additive; M1–M3 contracts stay valid. Guardrails §14 and the M3 FP guardrails apply to every new signal.

### 17.1 HTTP/3 and QUIC transport fingerprinting
- **Listener:** the edge serves HTTP/3 with `quic-go/http3` on UDP, at the same address as HTTPS (`AB_EDGE_HTTPS_ADDR`; dev 8443/udp), when `AB_HTTP3_ENABLED=1` (default 1).
  - TCP HTTPS responses carry `Alt-Svc: h3=":<AB_HTTP3_ALT_PORT>"; ma=86400`. The value is the public port; the default is the HTTPS listen port.
  - Same handler, same decisions. `RequestContext` gains `Transport` = `h1`|`h2`|`h3` (attr `transport`).
- **Fingerprint capture:**
  1. The edge wraps the UDP `net.PacketConn` and decrypts the client's first Initial packet(s). It uses the RFC 9001 §5.2 initial secrets, derived from the client DCID (QUIC v1 and v2).
  2. It reassembles the ClientHello from CRYPTO frames. The ClientHello may span packets; give up after 3 packets or 4 KB.
  3. It computes two values:
     - `ja4q`: JA4 with transport char `q`.
     - `qtp`: the first 12 hex chars of SHA-256 over the ordered list of transport-parameter IDs, plus:
       - the values of `max_idle_timeout`, `max_udp_payload_size`, `initial_max_data`, `initial_max_stream_data_bidi_local`, `initial_max_streams_bidi` and `active_connection_id_limit`;
       - whether GREASE parameters are present.
  4. The capture is keyed by connection (DCID → conn) and attached to every request on that connection.
  - Capture failures ⇒ attrs empty, never an error.
- **Signals** (`decision/signals/l1quic`, request phase, inline):
  - `l1.quic.profile_mismatch` (weight 1.5, category `spoofed_client`): the UA/client-hint browser family has QUIC profiles, and neither `ja4q` nor `qtp` matches any of them.
  - `l1.quic.library` (weight 2.0, `automation_tool`): `qtp`/`ja4q` matches a known library profile (quic-go, quiche, ngtcp2, aioquic, msquic, curl's QUIC backends).
  - Profile DB: `decision/signals/l1quic/profiles.json`, with source notes per entry (captured browser + version, or library + version).
  - Silent when the request is not HTTP/3. Attrs `ja4q`, `qtp`.
- **Ports:** Compose also publishes `${AB_HOST_PORT_EDGE_HTTPS}/udp`. No Windows firewall changes; dev tests use localhost.

### 17.2 ACME on-demand TLS for custom domains
- **Configuration:** the edge uses CertMagic when `AB_ACME_ENABLED=1` (dev 0).
  - `AB_ACME_CA`: directory URL. Default Let's Encrypt production; staging and Pebble are allowed.
  - `AB_ACME_CA_ROOT`: PEM path for a private ACME CA such as Pebble.
  - `AB_ACME_EMAIL`: operator contact.
  - `AB_ACME_AGREE=1` is required.
- **Issuance rules:**
  - On-demand issuance happens **only for hosts where `ab:domain:{host}` exists with `verified = true`** (CertMagic `DecisionFunc`).
  - Never for IP literals, platform hosts, or hosts that already have a static certificate.
  - Rate limit `AB_ACME_RATE_PER_MIN` (default 10), plus per-host exponential backoff on failure.
- **Certificate selection by SNI:**
  - Static `AB_EDGE_TLS_CERT/KEY` for `AB_DEFAULT_HOSTS` and SNI-less clients; CertMagic for everything else.
  - Challenges: TLS-ALPN-01 on the HTTPS listener, HTTP-01 on `AB_EDGE_HTTP_ADDR`.
  - The TCP and QUIC listeners use the same `GetCertificate`.
- **Storage** (shared by all edge replicas):
  - A CertMagic `Storage` on Redis (`ab:acme:*`). Locks use `SET NX PX` with renewal.
  - Private keys are encrypted at rest with `AB_ACME_STORAGE_KEY` (AES-256-GCM).
  - The edge writes `ab:acme:status:{host}` = `{"state":"pending|valid|failed","notAfter":…,"lastError":…,"updatedAt":…}`. The API exposes it as `tls` on the domain resource (OpenAPI additive), and the dashboard shows it.
- **Tests and CI** use **Pebble** (`ghcr.io/letsencrypt/pebble` + `pebble-challtestsrv`) on an isolated Docker network. Never a public CA from tests.

### 17.3 Cross-site telemetry pooling (global trust downgrade)
- **Org setting `pooling`:** `off` | `consume` | `contribute`.
  - Default **`consume`**: the org uses the pool and shares nothing.
  - `contribute` is an explicit opt-in that also shares. The privacy-notice template explains it.
  - API/OpenAPI: a `PATCH /org` field, audit-logged and published in the org config the edge reads.
- **Reports:** for orgs with `contribute`, the edge publishes a `PoolReport` on NATS JetStream subject `ab.pool.v1` (stream `AB_POOL`, retention 7 d).
  - When: after a final BOT/DECEIVE verdict, or a trap veto (`l8.honeypot.hit`, `l8.canary.hit`, `l7.pow.invalid`, `l7.key.invalid`).
  - Body: `{"v":1,"kind":"ip"|"device"|"kid","h":"<poolId>","o":"<orgTag>","sev":1|2|3,"ts":…}`.
  - `poolId = b64url(HMAC-SHA256(AB_POOL_KEY, kind+"|"+id))[:22]`, where id is the ipHash, deviceHash or kid — never a raw IP.
  - `orgTag = b64url(HMAC-SHA256(AB_POOL_KEY, "org|"+orgId))[:11]`.
  - `kind = ip` is never reported for mobile, CGNAT, private or verified-agent IPs (§9 shared-IP rules).
  - sev: 3 = trap veto, 2 = BOT, 1 = DECEIVE.
- **Aggregation:**
  - Edges consume `ab.pool.v1` as one durable queue group.
  - They maintain `ab:pool:{kind}:{poolId}`: a Redis ZSET with member = orgTag and score = max sev×1e13+ts. TTL 7 d, refreshed on write.
  - Per-org rate limit on reports (`AB_POOL_MAX_PER_ORG_MIN`, default 600), so one org cannot poison the pool.
- **Signal** `l8.pool.flagged` (`decision/signals/l8pool`; request + sensor phase; I/O; weight 1.5; category `reputation`):
  - Applies to orgs with `pooling ≠ off`. It counts distinct orgTags within 7 d across the request's ip, device and kid pool keys, **excluding the requesting org's own**.
  - Fires when the count n ≥ `AB_POOL_MIN_ORGS` (default 3). Score `min(1, (n − 2) / 3)`; confidence 0.6 for `ip`, 0.8 for `device`/`kid`.
  - Never a veto. Never fires for whitelisted or verified agents, and never for `ip` on mobile/CGNAT/private.
  - Attr `pool_orgs`.
- **Federation:** multi-region federation (NATS leafnodes/superclusters) is documented, not built.

### 17.4 Observability
- **Tracing:** OpenTelemetry in the edge (Go SDK) and in API + ingest (Node SDK, with auto-instrumentation for http/fastify/pg/ioredis/nats where available).
  - Standard env: `OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_SERVICE_NAME`, `OTEL_TRACES_SAMPLER=parentbased_traceidratio`, `OTEL_TRACES_SAMPLER_ARG`.
  - Default sample ratio 0.01; the dev profile uses 1.0. Tracing is fully off when no endpoint is set.
  - Edge spans: `edge.request` → `decision` (attr phase) → one span per **I/O** collector, plus `sensor.collect`, `challenge.verify` and `beacon.collect`. Inline collectors appear only as span attributes.
  - Span attributes: `ab.org_id`, `ab.phase`, `ab.action`, `ab.risk_bucket` (0–9). Never raw IPs, UAs, cookies or tokens.
  - Overhead budget: `BenchmarkDecide` + < 5 µs with tracing on at ratio 0.
- **Metrics:** the existing Prometheus endpoints stay.
  - Edge adds `ab_signal_hits_total{layer,signal,phase}` (cardinality bounded by the catalogue) and `ab_decisions_total{phase,action,mode}`.
  - API + ingest expose `/metrics` (prom-client) on the private port: request duration by route, NATS consumer lag, ClickHouse insert batch size/latency, DLQ count.
- **Compose profile `observability`** (`docker compose --profile observability up -d`):
  - Services: OpenTelemetry Collector, Prometheus (scrapes edge/api/ingest), Tempo (traces), and Grafana with provisioned datasources (Prometheus, Tempo, ClickHouse plugin).
  - Dashboards in `infra/grafana/dashboards/*.json`:
    - Edge overview: rps, p50/p99 per phase, errors, degraded collectors.
    - Decisions: action mix, risk histogram, per mode.
    - **Signals: per-layer and per-signal hit rates.**
    - Sensor & challenge funnel: served → collected → solved → destination, unresolved.
    - Ingest & NATS: lag, DLQ.
    - API.
  - Example Prometheus alert rules in `infra/prometheus/rules.yml`.
  - Bound to 127.0.0.1; Grafana on port 3001, Prometheus on 9090.

### 17.5 Deployment and CI/CD
- **Helm** chart `infra/helm/antibot`:
  - Edge: Deployment + HPA + PDB. Its Service exposes TCP 443, UDP 443 for HTTP/3 and TCP 80 for HTTP-01, with `externalTrafficPolicy: Local` to keep client IPs.
  - api, ingest, dashboard.
  - A pre-install/pre-upgrade migration Job: Postgres, plus the ClickHouse one-shot step with ingest scaled to 0 during the 005-style backfills (§16.8/T-037).
  - Secrets from values or `existingSecret`. External Postgres/Redis/NATS/ClickHouse via values.
  - `dev.enabled=true` adds single-replica in-chart StatefulSets, for a kind smoke test only.
  - `helm lint` and `helm template | kubeconform -strict` clean.
- **Terraform** `infra/terraform`:
  - Module `modules/antibot` installs the Helm release on an existing cluster via the `helm` and `kubernetes` providers and creates the Secrets. No cert-manager or ingress is needed, because the edge terminates TLS.
  - Plus `examples/existing-cluster`.
  - `terraform fmt -check` and `terraform validate` clean. Cloud-specific clusters are out of scope (documented).
- **GitHub Actions** (`.github/workflows/`):
  - `ci.yml`, on push/PR:
    - Go build/vet/`test -race`/govulncheck.
    - Node lint/typecheck/test with service containers (postgres, redis, nats, clickhouse).
    - Sensor headless browser tests and the harness selftest.
    - helm lint/template/kubeconform and terraform fmt/validate.
    - The ACME test against Pebble.
  - `release.yml`, on tags `v*`: multi-arch images to GHCR with SBOM + provenance, and release notes.
  - `dependabot.yml`.
  - The repository placeholder stays `YOUR-ORG/antibot` until export. Nothing is pushed to GitHub before the user approves the release.

### 17.6 Scale and latency hardening
- **Load suite** `testing/load/` (k6 via `docker run grafana/k6`):
  - Scenarios: request phase, sensor phase, challenge verify, beacon, and a mixed realistic profile. Thresholds live in the scripts; results as JSON + summary.
  - Report sustainable req/s per edge core and p50/p99 at 80 % of saturation on this machine (Docker Desktop NAT stated), with pprof CPU/alloc profiles and the fixes made.
- **Redis:**
  - Multi-key collector reads are pipelined.
  - Pool size `AB_REDIS_POOL_SIZE`; optional read replica `AB_REDIS_READ_URL` for read-only collectors.
  - Redis Cluster compatibility is documented: which operations are multi-key, hash tags `{orgId}` where needed, no cross-slot transactions on the request path.
- **Carried from M2:**
  - Decision-log page query < 300 ms over 30 days on 10 M rows (fix 16: a projection, or a log table ordered for the query).
  - Exact `unresolved` in the rollup path (fix 17).
  - CGNAT shared-IP flag handling: per-device decay instead of a flat 24 h address flag.

### 17.7 Security, privacy, operations
- **Security documentation and audit:**
  - `docs/security/checklist.md`: OWASP ASVS 4.0 L2-based; per item, status, evidence/test and owner.
  - `docs/security/threat-model.md`: STRIDE per component and trust boundary.
  - Dependency audit: `govulncheck`, `npm audit --omit=dev`, and a licence inventory incl. the Redis 7 licence and sharp's LGPL binaries.
  - Secrets inventory with rotation procedures for `AB_TOKEN_KEY`, `AB_FP_HASH_KEY`, `AB_IP_HASH_KEY`, `AB_SESSION_SECRET`, `AB_POOL_KEY` and `AB_ACME_STORAGE_KEY`, with dual-key windows where tokens must survive rotation.
  - Findings are fixed with tests, or recorded with a risk acceptance.
- **Privacy and operations documents:**
  - `docs/privacy/privacy-notice-template.md`, for operators. It covers the sensor, behaviour, device key, beacon, click id, conversions, pooling and login risk: purpose, legal-basis guidance, retention, rights, and contact placeholders.
  - `docs/privacy/dpia-notes.md`.
  - `docs/runbook.md` for production: deploy, rollback, migrations, key rotation, incident response, backup/restore, scaling, alert handling.
- **Env added in M4:** `AB_HTTP3_ENABLED`, `AB_HTTP3_ALT_PORT`, `AB_ACME_ENABLED`, `AB_ACME_CA`, `AB_ACME_CA_ROOT`, `AB_ACME_EMAIL`, `AB_ACME_AGREE`, `AB_ACME_RATE_PER_MIN`, `AB_ACME_STORAGE_KEY`, `AB_POOL_KEY`, `AB_POOL_MIN_ORGS`, `AB_POOL_MAX_PER_ORG_MIN`, `AB_REDIS_POOL_SIZE`, `AB_REDIS_READ_URL`, and the standard `OTEL_*`.
- **Redis keys added in M4:** `ab:acme:*`, `ab:acme:status:{host}`, `ab:pool:{kind}:{poolId}`.
- **New signal IDs:** `l1.quic.profile_mismatch` (1.5), `l1.quic.library` (2.0), `l8.pool.flagged` (1.5). Calibrated in the final matrix.

## 18. Milestone 5 contracts — external CAPTCHA providers, 404 bot action, closing the M3/M4 gaps  [supervisor, M5]
Single branch `milestone-3` continues; tag `m5` at the end. Everything below is additive; stored links and orgs keep their behaviour unless stated.

### 18.1 Bot action `notfound` (show bots a 404 page)
- `BotAction` enum adds `"notfound"` everywhere it exists: `engine.BotAction` (`BotActionNotFound`), OpenAPI `BotAction`, `contracts/schemas/link-config.schema.json`, API validation, dashboard link form (label "Show a 404 page", with the hint "bots see the same response as a link that does not exist").
- Engine mapping (§6.2): `notfound → BLOCK` (like `tarpit`/`block`). Policy normalisation in the edge accepts it.
- **Request phase**: BLOCK with `notfound` answers **byte-identically** to the edge's response for an unknown slug on that host (`Handler.notFound`: status 404, same headers incl. `Cache-Control: no-store`, same body; no device cookie, no debug header, no `Set-Cookie`). A test asserts equality of status, headers and body with a real unknown-slug response.
- **Later phases** (sensor collect, PoW verify, puzzle verify, captcha verify): a bot verdict on a `notfound` link answers `{"u": "<the link's own public URL incl. query>"}` and sets `ab:nf:{linkId}:{ipHash}` (STRING "1", TTL 600 s). The request phase checks that key **only for links whose botAction is `notfound`** (before the decision; a Redis error = no marker) and, when present, answers the identical 404 without running the decision (event below, `reasons: ["404 marker from an earlier bot verdict"]`). So the bot ends on the original URL showing "Not Found".
- Event: `outcome = "bot_404"` (new value; `not_found` stays reserved for unknown slugs), `action = "BLOCK"`, `type` unchanged for the phase. Analytics count `bot_404` as bot traffic (same bucket as `block`/`tarpit`).
- Dashboard "Why?" / decision log label: "404 (bot)". The UI warning shown for `block` does not apply (a 404 is not an obvious block).

### 18.2 External CAPTCHA providers (opt-in per organisation)
- **Providers** (`CaptchaProvider` enum): `none` (default), `turnstile` (Cloudflare Turnstile), `hcaptcha`, `recaptcha_v2` (checkbox), `recaptcha_v3` (score). Siteverify endpoints: Turnstile `https://challenges.cloudflare.com/turnstile/v0/siteverify`, hCaptcha `https://api.hcaptcha.com/siteverify`, reCAPTCHA `https://www.google.com/recaptcha/api/siteverify`. Dev-only override per provider for tests: `AB_CAPTCHA_VERIFY_URL_{TURNSTILE|HCAPTCHA|RECAPTCHA}` (refused unless `AB_ENV=dev`).
- **Org setting** (OpenAPI `OrgDetail.captcha`, `OrgUpdateRequest.captcha`; `OrgUpdateRequest` keeps `additionalProperties: false` and makes `pooling` optional so either field can be patched alone):
  `captcha: { provider, siteKey: string|null, secretSet: boolean (read-only), secret: string (write-only, never returned), minScore: number 0..1 (recaptcha_v3 only, default 0.5), useForInteractive: boolean (default true) }`. Owner/admin only, audited as `org.captcha_change` (never logging the secret). Provider ≠ `none` requires `siteKey` and a secret (new or already stored); a **provider change** requires both `siteKey` and `secret` in the same request (`400 captcha_site_key_required` / `captcha_secret_required`) — keys belong to one provider, and a kept ciphertext would make every check fail open (clarified after the T-061 review, M5 fix list 4); switching to `none` deletes the stored secret.
- **Secret storage**: Postgres column `orgs.captcha_secret_enc` (migration additive) = AES-256-GCM with a key derived by HKDF-SHA256 from `AB_CAPTCHA_KEY` (new env, ≥ 32 chars, purpose `captcha-secret-v1`, format `v1.<iv>.<tag>.<ct>`). The API publishes `ab:orgcfg:captcha:{orgId}` = JSON `{"v":1,"provider","siteKey","secretEnc","minScore","useForInteractive"}` on change and on startup reconcile (same pattern as pooling); the edge decrypts `secretEnc` with the same derived key and caches per org for 15 s. Redis never holds a plaintext secret. `AB_CAPTCHA_KEY` empty → providers cannot be configured (API answers `409 captcha_key_missing`) and the edge treats every org as `none`. Prod: placeholder values (`dev-only`, `change-me`) are refused like `AB_POOL_KEY`. Bootstrap generates it on fresh installs and appends it on upgrades.
- **Where the captcha appears**:
  1. `ChallengeType` adds `"captcha"`: a CHALLENGE (request phase with the sensor off, or sensor phase) goes **directly** to the provider page instead of PoW. Org provider `none` → behaves as `pow` (counter `ab_captcha_fallback_total{reason="no_provider"}`). Permissive mode → behaves as `invisible` (guardrail 1).
  2. The **interactive step** (after PoW, §16.1 step 3 and §18.3): when the org has a provider and `useForInteractive = true`, the provider page replaces the built-in puzzle; otherwise the built-in puzzle.
- **Edge routes** (reserved): `GET /__ab/c/k?t=<ticket>` (captcha page), `POST /__ab/c/captcha` (verify). Ticket = PoW ticket format with domain `"ab-cap-t1|"`, json `{cid, rid, lid, iph, exp (issue + 300 s), prov}`; snapshot `ab:cap:{cid}` (TTL 300 s, `GETDEL` single use) = the PoW snapshot fields. Verify body (`application/json`, ≤ 16 KB): `{"v":1,"t":"<ticket>","token":"<provider response token>","l6":{…}}` → `{"u":"<url>"}`.
- **Server-side verification**: POST `secret` + `response` (+ `idempotency_key` = cid for Turnstile; **no `remoteip`**, to send the provider as little as possible) with a 3 s timeout. Solved only if `success = true`, the provider-reported `hostname` equals the request host (case-insensitive; empty hostname from a test key is accepted only when `AB_ENV=dev`), `challenge_ts` is within 300 s, and for `recaptcha_v3` `score ≥ minScore` and `action = "ab_challenge"`. Attrs for the challenge phase: `captcha_status` = `solved`|`failed`|`error` (timeout, network, 5xx), `captcha_provider`, `captcha_score` (v3). Bad/consumed ticket → decoy + `challenge_fail` (as PoW).
- **Signals** (collector `signals/l7challenge`, challenge phase): `l7.captcha.solved` (weight 0, informational — CAPTCHA farms solve them), `l7.captcha.failed` (3.0, `automation_tool`), `l7.captcha.low_score` (2.0, v3 below `minScore`). `captcha_status = error` → no signal and the outcome is **ALLOW** (fail-open: the visitor must not be stuck when the provider is down; metric `ab_captcha_verify_total{provider,result="error"}`).
- **Page**: neutral, `noindex`, `no-store`, visible "Checking your browser…", the provider widget (`data-sitekey`, `data-action="ab_challenge"` where supported), and an accessible fallback link to an extra PoW round (as the puzzle). CSP adds only the chosen provider's origins: Turnstile `https://challenges.cloudflare.com` (script-src, frame-src, connect-src); hCaptcha `https://hcaptcha.com https://*.hcaptcha.com`; reCAPTCHA `https://www.google.com/recaptcha/ https://www.gstatic.com/recaptcha/` (script-src, frame-src).
- **Metrics**: `ab_captcha_verify_total{provider,result}`, `ab_captcha_verify_seconds{provider}`, `ab_captcha_fallback_total{reason}`.
- **Events**: challenge-phase events carry `captchaProvider` and `captchaStatus` (optional fields, ClickHouse columns added by migration `007_*` with defaults; never the token or secret).
- **Privacy**: an external provider receives the visitor's IP, browser data and its own cookies. Opt-in per org; the dashboard setting shows this notice; `docs/privacy/` (privacy-notice template, DPIA notes) and `sensor/PROBES.md` (challenge pages) are updated.
- **Testing**: unit and edge integration tests use a fake siteverify server via the dev override; one E2E per provider family uses the providers' **published test keys** (always-pass and always-fail pairs; look them up in each provider's documentation, do not invent them) against the real siteverify endpoints, headless.

### 18.3 Interactive step after PoW when automation was detected (closes "stealth headless pass via PoW")
§16.1 step 3 is extended: in strict/balanced mode, when the challenge-phase outcome after a **solved** PoW would be ALLOW — a direct ALLOW **or** a still-ambiguous CHALLENGE that the §16.1 fail-open turns into ALLOW (clarified after T-063c) — **and** (`Decision.EscalatedBy != ""` **or** a prior signal `l3.auto.cdp` has points > 0), the visitor gets the **interactive step** (provider captcha per §18.2, else the built-in puzzle) **for any `challengeType` that reached PoW** (`pow`, `interactive`). This rule does not depend on `AB_INTERACTIVE_ENABLED` (which keeps governing `interactive` links); it is controlled by `AB_ESCALATE_INTERACTIVE` (default `1`; `0` disables). Reason text `interactive step required: <signal id>`; event attr `interactive_reason` = `escalation`|`link`. Puzzle/captcha outcome rules (§16.1 step 4) apply unchanged (still ambiguous → ALLOW).

### 18.4 L6: timing-robust synthetic pointer evidence (closes "synthetic mouse 28 %")
Finding (T-042b, supervisor analysis): CDP-dispatched moves reach the page with jittered timestamps, so `speedCv` exceeds 0.10 on perfectly straight interpolated paths and `l6.pointer.linear` never fires. Additions (client aggregate fields are optional; old clients unaffected):
- `l6.pointer.stepCv` = coefficient of variation of the distances between consecutive pointer samples (spatial, timing-independent; interpolated synthetic paths ≈ 0) and `l6.pointer.turnMax` = the largest absolute turning angle between consecutive segments (radians, 3 decimals).
- `l6.pointer.linear` fires when `n ≥ 8`, `pathLen ≥ 150`, `straightness ≥ 0.995` and (`speedCv ≤ 0.10` **or** `stepCv ≤ 0.05`).
- New `l6.pointer.synthetic` (weight 1.5, `automation_tool`, confidence 0.6): `n ≥ 15`, `coalesced ≤ 1.05` (and > 0), `stepCv ≤ 0.10` and `turnMax ≤ 0.02` — the combined signature of programmatic interpolation. Never on touch input.
- Weights are starting values: the M5 headed batch (§18.6) measures both on real-browser humans; a rule that fires on any human run is disabled or tightened before the defaults ship.

### 18.5 Edge HSTS
`AB_EDGE_HSTS` = the `Strict-Transport-Security` value the edge sends on **every HTTPS response** (TLS and HTTP/3: redirects, challenge and sensor pages, decoys served by the edge, 404s). Default `max-age=31536000` when `AB_ENV=prod`, empty (off) when `AB_ENV=dev`; `off` disables. Never on plain-HTTP responses. No `includeSubDomains`/`preload` by default (custom domains belong to customers; documented in `docs/deploy.md`).

### 18.6 Measurement and validation items
- **HTTP/3 throughput** (M4 fix-list 9): `testing/load/h3load` (Go, quic-go `http3` client; flags: target, connections, streams per connection, duration, insecure-skip-verify for the dev CA) reporting req/s, p50/p99 and errors; the edge gets `AB_QUIC_CAPTURE` (default `1`; `0` = HTTP/3 without the Initial-capture wrapper) so the capture cost is measured as an A/B at the same concurrency; HTTP/2 comparison with k6 at the same concurrency.
- **Helm on a real cluster** (M4 fix-list 1): one local `kind` install of the chart with the release images (`scripts/ci/smoke-kind.sh`, `kind load image-archive` if `docker-image` loading stalls), health of all pods, one protected link answered through the cluster.
- **CI** (M4 fix-list 5): not run on GitHub this milestone (no remote); local validation = `actionlint` on `.github/workflows/*.yml` and `shellcheck` on `scripts/ci/*.sh`, both clean.
- **Headed batch** (T-042 Part B, released by the user for M5): real-browser humans (Edge, Chrome, Firefox incl. privacy variants) across strict/balanced/permissive × invisible/pow/interactive/captcha; human false-positive rate with the split; human cost of §18.3 and §18.4; HTTP/3 from normally launched browsers where they use it with the dev CA (report honestly if they refuse QUIC to a non-public root); headed stealth bots against §18.3; labels → model retrain → shadow if `deployable`.
- **Export**: the public archive keeps `docs/tasks/*-fixlist.md` (only the task briefs, `_common.md` and `docs/plan.md` stay excluded), so the reports' fix-list references resolve.

### 18.7 Contract additions summary
- Env: `AB_CAPTCHA_KEY`, `AB_CAPTCHA_VERIFY_URL_*` (dev), `AB_ESCALATE_INTERACTIVE`, `AB_EDGE_HSTS`, `AB_QUIC_CAPTURE`.
- Redis: `ab:orgcfg:captcha:{orgId}`, `ab:cap:{cid}`, `ab:nf:{linkId}:{ipHash}`.
- Routes: `GET /__ab/c/k`, `POST /__ab/c/captcha`.
- Enums: `BotAction += notfound`, `ChallengeType += captcha`, event `outcome += bot_404`, `outcome += cloaked`.
- Signals: `l7.captcha.solved` (0), `l7.captcha.failed` (3.0), `l7.captcha.low_score` (2.0), `l6.pointer.synthetic` (1.5); `l6.pointer.linear` rule widened.

### 18.8 Opt-in cloaking of verified agents (verified crawlers see a different page)
Inverts §14 guardrail 4 for operators who need it, without touching the default. Everything is gated on `AB_CLOAK_VERIFIED_AGENTS`.
- **Trigger**: after the request-phase decision, `Handler.cloakVerified` fires only when `AB_CLOAK_VERIFIED_AGENTS=1` **and** `Decision.Category == verified_agent` (i.e. `l1.agent.verified`, VetoAllow, or a trusted Web Bot Auth signature, `l7.botauth.verified`). Humans, whitelisted addresses and every other bot keep their normal action (destination / decoy / tarpit / block / 404).
- **Response**: `AB_CLOAK_HTML_FILE` (path, read at startup) wins when readable, else `AB_CLOAK_HTML` (inline). Configured → status **200**, `Content-Type: text/html; charset=utf-8`, `Cache-Control: no-store`, body verbatim. Neither set → the **byte-identical** unknown-slug 404 (`Handler.notFound`: 404, same headers/body, no device cookie, no debug header). No login, no redirect, no destination URL in the response.
- **Event**: `action = "BLOCK"`, `outcome = "cloaked"` (new enum value), `verified_agent = true` retained, `dest_host` empty. Analytics treat `cloaked` as bot traffic (same bucket as `bot_404`/`block`). Dashboard "Why?" / decision log label: "Cloaked".
- **Guardrails kept**: a cloaked hit still flags nothing (it is a VetoAllow before cloaking) and never records navigation/enumeration evidence against the agent. `/robots.txt` still answers `Disallow: /`, so well-behaved crawlers do not fetch link slugs in the first place.
- **Testing**: `edge/internal/server/cloak_test.go` — 404 byte-identity vs an unknown slug, the configured HTML page at 200, cloaking off = ALLOW/destination, and that humans plus unverified bots are untouched. `AB_CLOAK_*` parsing in `edge/internal/config/config_test.go`.
