# Threat model (STRIDE) — ANTIBOT M1–M4

Scope: the repository at the end of M3 plus the M4 features as specified in `docs/architecture.md` §17 (HTTP/3, ACME, pooling). M4 code is reviewed here from its contract; its code review happens at integration (T-056). Findings carry the ids used in `docs/security/checklist.md` ("F-n"). Authoritative contracts: `docs/architecture.md`; ASVS mapping: `checklist.md`.

## 1. Assets and actors

| Asset | Why it matters |
|---|---|
| Visitor privacy data (ipHash, device hash/id, UA family, behaviour features, key id) | Pseudonymous personal data; see `docs/privacy/dpia-notes.md` |
| Operator accounts, sessions, API keys, TOTP secrets, alert channel secrets | Control of an org's links, whitelists and analytics |
| Link configuration (destinations, decoys, whitelists) | Integrity decides where visitors are sent |
| Detection logic and thresholds (signal weights, PoW difficulty, model files) | An attacker who learns them evades detection; model poisoning degrades it |
| Signing keys (`AB_TOKEN_KEY`, `AB_FP_HASH_KEY`, `AB_IP_HASH_KEY`, `AB_SESSION_SECRET`, `AB_POOL_KEY`, `AB_ACME_STORAGE_KEY`) | Forging tickets, clearance, click ids; de-pseudonymising hashes; reading TLS private keys |
| Availability of the redirect path | A link outage is a customer outage |

Actors: anonymous internet visitor (human or bot, the main adversary), authenticated operator (viewer/member/admin/owner), another tenant (cross-org), platform admin, a compromised dependency or container, an operator mistake.

Trust boundaries: B1 internet to edge (TCP 443/80, UDP 443); B2 internet to dashboard/API; B3 edge/api/ingest to the internal data plane (Redis, NATS, ClickHouse, Postgres); B4 edge/api to third parties (ACME CA, bot-auth directories, webhook targets, HIBP, intel feeds); B5 build/supply chain to runtime; B6 tenant to tenant (all within the B3 stores).

## 2. Per component

"Mitigation" cites the control in place; "Residual" is accepted or tracked.

### 2.1 Edge (redirect + decision engine) — B1
| | Threat | Mitigation | Residual |
|---|---|---|---|
| S | Forged client IP via `X-Forwarded-For` | The edge derives the client IP from the connection; XFF is honoured only from configured trusted proxies; dev `x-ab-test-*` headers are stripped and ignored outside `AB_ENV=dev` (test `TestTestHeadersAndClientIP`) | Misconfigured `AB_TRUSTED_PROXIES` behind a CDN (runbook) |
| S | Replayed / forged sensor ticket, PoW ticket, click id, honeypot token | HMAC-SHA256 with domain separation, expiry, single-use markers; honeypot and decoy references are bound to the issuing address (T-036) | Key compromise: rotate (dual-key window, F-3) |
| T | Tampered sensor payload | AES-GCM envelope keyed per ticket id; invalid payloads get a decoy answer, never an error | The sensor runs client-side: a determined attacker can emulate it (a product limit) |
| R | Disputed block/allow | Every decision is an event with signals, versions and ipHash (ClickHouse) | Retention windows in the privacy notice |
| I | Detection details leaked in responses | Uniform 302/404 shapes, no signal names in public responses; dev ring (`/__ab/dev/*`) only with `AB_ENV=dev` and `AB_DEV_DEBUG=1` | None |
| I | Open redirect | Redirect targets come only from signed link configuration; the dev `as-ip` `next` parameter is path-only (F-9, fixed with a test) | None |
| D | Slow-body / header flood, large bodies | `ReadHeaderTimeout` 10 s; per-route body caps (envelope 32 KB, beacon, PoW, puzzle); tarpit budget | No `ReadTimeout`/`MaxHeaderBytes` on `http.Server` (F-5, proposal for `run.go`); Go stdlib advisories fixed in go1.26.11 (F-1) |
| D | Redis outage | Collectors degrade, the decision path never panics; `/readyz` reports | By design protection degrades before availability |
| E | Dev switches in production | Edge ignores `AB_DEV_*` when `AB_ENV=prod`; the API refuses the published dev secrets at start-up in prod (F-2, fixed) | |

### 2.2 Sensor (JS in the visitor's browser) — B1
| | Threat | Mitigation | Residual |
|---|---|---|---|
| S/T | Replayed or fabricated payload | Signed ticket, per-ticket key, server-side plausibility signals (L3–L5) | Emulation by a patient attacker |
| I | Fingerprint exfiltration to third parties | The payload goes only to `/__ab/s/collect` on the same origin; CSP `connect-src 'self'` | |
| D | Sensor slows the page | Time budgets (`sensor/README.md`), hash deadline | Tracked in the M3 fix list |
| E | XSS through link data in the sensor page | Pages come from fixed templates; CSP with nonce; no link data reflected | |

### 2.3 Challenge pages (PoW, puzzle, invisible) — B1
| | Threat | Mitigation | Residual |
|---|---|---|---|
| S | Pre-solved or shared solutions | Per-request seed, `cid`, expiry, one-time use; difficulty is server-side | Solver farms (economic) |
| T | Solution of another request replayed | Ticket binds request, link, ipHash | CGNAT shares an ipHash by design |
| D | Verification used as CPU DoS | Bounded body, cheap hash check, `TestPowVerifyLatencyP99` | Timing test is load-sensitive (M3 fix 2) |
| I | CSP escape | Page CSP with nonce, restricted `worker-src`; headless smoke test (`csp_smoke_test.go`) | |

### 2.4 Beacon, pixel, click id — B1
| | Threat | Mitigation | Residual |
|---|---|---|---|
| S | Conversions forged with a guessed click id | Click id = `b64url(rid).HMAC[:16]`, verified server-side (edge pixel, API postback) and must resolve to a record of the same org | 64-bit MAC: online guessing bounded by rate limits; accepted |
| T | Inflated conversions by replay | Re-delivery collapses on `(org, request, conversion)` | Operator-side postback abuse |
| I | Click ids in referrers | Same-site pixel with `Referrer-Policy`; the id carries no PII | Operator notice (privacy template) |
| D | Beacon flood | 32 KB cap, per-IP counters, async queue drops when full | |

### 2.5 API (Fastify) — B2
| | Threat | Mitigation | Residual |
|---|---|---|---|
| S | Credential stuffing / brute force | Argon2id, HIBP k-anonymity, route rate limit (10/min on auth routes), account lock at 20 failures, IP lock only for stuffing patterns (T-038), TOTP with replay protection, keyed-HMAC recovery codes | No absolute session lifetime (F-6) |
| S | API key theft | Keys `ab_<prefix>_<secret>`, SHA-256 at rest, constant-time compare, scope per route, per-key rate limit, act with the creator's current role | Bearer secrets: rotate on leak |
| T | Cross-tenant access | Every query filters by `req.auth.orgId`; role re-read each request; cross-org tests in the suites | |
| R | Unlogged admin actions | `audit_log` for key/member/domain/whitelist/org changes and `apikey.use` | Audit log shares the database a platform admin can reach |
| I | Error leakage | 5xx replaced by a generic message; Zod errors list fields only; logs hold no IPs or query strings | |
| D | Large bodies / collections | Fastify `bodyLimit` (1 MiB), Zod length limits; zod advisory GHSA-mrhx-c7xc-m3w5 (F-4) | Bounded by `bodyLimit` |
| E | RBAC bypass | `requireRole` on every mutating route (table in `checklist.md` V4); API keys refused on session-only routes (`api_key_not_allowed`) | |
| E | SSRF through alert webhooks | HTTPS only, resolved addresses validated and pinned, no redirects, private/metadata ranges refused (`alerts/delivery.ts`) | |

### 2.6 Dashboard (Next.js) — B2
| | Threat | Mitigation | Residual |
|---|---|---|---|
| S/E | CSRF | Cookie `HttpOnly`, `SameSite=Lax`, `Secure` in prod; the API takes JSON only and allows no foreign origins | |
| I/E | XSS | React escaping; the only `dangerouslySetInnerHTML` is the static theme script in `layout.tsx` (a CSP must allow it by hash or nonce) | No CSP / frame-ancestors / HSTS headers in `next.config.ts` (F-7: proposal for T-056, not editable here) |
| I | API proxy | `/api/*` rewrite to the API; cookies stay same-origin | |

### 2.7 Ingest worker / NATS — B3
| | Threat | Mitigation | Residual |
|---|---|---|---|
| S/T | Rogue publisher injects events | NATS on the private network only; dev compose binds 127.0.0.1; events are schema-validated, invalid ones go to the DLQ | NATS has no authentication in the shipped compose/chart defaults (F-8): operators enable NATS auth + TLS (runbook) |
| D | Poison message / backlog | DLQ subject, batch retry, consumer-lag metric and alert | |
| I | Events hold only hashes | See DPIA | |

### 2.8 Redis
| | Threat | Mitigation | Residual |
|---|---|---|---|
| T | Anyone with Redis access can write link config, whitelists and flags (the edge trusts it) | Private network, `requirepass`/ACL in production (runbook); dev binds loopback | No password in the dev compose (F-8) |
| I | Sessions (`ab:sess:*`), per-IP state | TTLs; hashes only for IPs | High-value store: restrict access, encrypt at rest |
| D | Key-space growth | Hot keys carry TTLs (architecture §9, runbook capacity) | |
| | Licence | Redis 7.4+ is RSALv2/SSPLv1 (`licences.md`) | Valkey is a drop-in alternative |

### 2.9 ClickHouse
| | Threat | Mitigation | Residual |
|---|---|---|---|
| T/I | SQL injection | All user values are bound parameters (`{name:Type}`); only database/table identifiers are interpolated and pass `assertIdentifier` | |
| I | Cross-tenant read | Every analytics query has `org_id = {orgId}`; export/stream scoped by org | |
| D | Expensive queries | Range caps, rollup path beyond 48 h, decision-log projection (T-055), `LIMIT`s, export row cap | |
| I | Retention | TTLs: events 90 d, conversions 365 d, login risk 90 d, rollups 400 d | |

### 2.10 Postgres
Holds accounts, memberships, links, audit log, API key hashes, encrypted TOTP and alert secrets. Threats: SQL injection (Drizzle parameterised queries; the drizzle-orm identifier-escaping advisory, F-4, concerns dynamic identifiers, which the code does not use); credential leak (Argon2id; AES-256-GCM with a key derived from `AB_SESSION_SECRET`); backup exposure (operator: encrypt backups). Residual: rotating `AB_SESSION_SECRET` invalidates the TOTP and alert-channel ciphertexts (F-3).

### 2.11 ML model files — B5
| | Threat | Mitigation | Residual |
|---|---|---|---|
| T | Swapped or poisoned model | The registry records SHA-256 per version; the loader refuses a mismatch (tested); activation is a platform-admin, audit-logged action | Registry and model directory share trust: protect the volume |
| T | Label poisoning | Labels are written by members/harness only; shadow mode and shadow metrics before activation | Operator review before `activate` |
| D | Bad model | Shadow then active; a load error refuses the model | |

### 2.12 Pooling (M4, §17.3) — B3/B6
| | Threat | Mitigation | Residual |
|---|---|---|---|
| I | Cross-org leakage of visitors | Reports carry only HMAC pool ids and an HMAC org tag, never raw IPs; default `consume` shares nothing; `contribute` is an explicit opt-in explained in the privacy template | `AB_POOL_KEY` is shared by all edges of one operator: protect it like `AB_TOKEN_KEY` |
| T | Poisoning by one org | Per-org report limit, at least 3 distinct orgs needed, never a veto, never for mobile/CGNAT/private IPs | Three colluding orgs |
| D | Pool growth | ZSET TTL 7 d, per-org limit | |

### 2.13 ACME / TLS automation (M4, §17.2) — B1/B4
| | Threat | Mitigation | Residual |
|---|---|---|---|
| S | Certificate issued for a host the platform does not own | Issuance only for verified custom domains; per-minute rate limit; HTTP-01 on port 80 | Review at T-056 integration |
| I | Private-key exposure | Account and certificate keys encrypted with `AB_ACME_STORAGE_KEY` in Redis | Redis compromise plus that key |
| D | CA rate limits exhausted by added domains | TXT verification before issuance, `AB_ACME_RATE_PER_MIN` | |

### 2.14 Supply chain and containers — B5
Go and npm dependencies are audited (results in `checklist.md` V14 and the T-055 report). Images: distroless non-root for the edge, `node` user for the API, non-root user for the dashboard; compose binds data stores to loopback. Residual: base images are tag-pinned, not digest-pinned (F-10); the Go toolchain must be at least 1.26.11 (F-1).

## 3. Top risks after this review
1. An unauthenticated, unencrypted data plane (NATS/Redis) if deployed without the hardening in the runbook (F-8).
2. Edge stdlib advisories until the toolchain and base image move to go1.26.11 (F-1).
3. Missing browser security headers on the dashboard (F-7) and missing read timeouts on the edge listeners (F-5).
4. `AB_SESSION_SECRET` rotation is disruptive (F-3).
