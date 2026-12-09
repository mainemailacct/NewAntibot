# Security checklist (OWASP ASVS 4.0, level 2 based) — ANTIBOT after M3

Status: **Pass** (met, evidence given), **Partial** (met with a stated gap), **Gap** (not met; finding id), **N/A** (not applicable to this system). Owner: the task or party that must act (`T-0xx` = the worker brief, `Operator` = the deployer, `T-056` = M4 integration). Evidence paths are relative to the repository root. Companion documents: `threat-model.md`, `licences.md`, `docs/runbook.md`, `docs/privacy/*`.

## 0. Findings summary (by severity)

| Id | Sev | Finding | State |
|---|---|---|---|
| F-1 | High | The Go toolchain 1.26.5 (and any image built from `golang:1.26-alpine` before 1.26.11) carries 8 reachable standard-library advisories (`govulncheck`: GO-2026-6859, -6809, -6617, -6613, -6612, -6611, -6610, -6608: net/http HTTP/1 and HTTP/2 server crashes, x/509 distrust list, mime/multipart). No vulnerability in any third-party Go module | **Fixed** (T-056): `go.mod` has `toolchain go1.26.11`; govulncheck clean (`docs/tasks/M4-fixlist.md` item 14). The base image tag `golang:1.26-alpine` still floats to the latest patch on rebuild. Owner T-054 (CI) / Operator |
| F-2 | High | The API server and ingest worker started with `AB_ENV=prod` on the published dev secrets (`AB_SESSION_SECRET`, `AB_TOKEN_KEY`, `AB_IP_HASH_KEY`, ClickHouse password) | **Fixed** (`assertProductionSecrets`, `api/test/t055-token-rotation.test.ts`) |
| F-3 | Medium | Secret rotation: `AB_TOKEN_KEY` had no dual-key window; `AB_SESSION_SECRET` derives the AES keys of TOTP secrets, alert-channel secrets and the recovery-code HMAC, so rotating it forces TOTP re-enrolment | `AB_TOKEN_KEY` **fixed** (edge `AB_TOKEN_KEY_PREV`, read by `edge/internal/config/config.go`, verify-only during a rotation window; API verification; tests); `AB_SESSION_SECRET`: documented procedure and risk acceptance (runbook "Key rotation") |
| F-4 | Medium | `npm audit --omit=dev`: zod (GHSA-mrhx-c7xc-m3w5, memory use on oversized constrained collections) in the API and transitive in the harness; drizzle-orm 0.36.4 (SQL injection through improperly escaped identifiers, fixed in a later minor); puppeteer-core transitive chain (extract-zip, basic-ftp: test harness only, not shipped). Dashboard, sensor, contracts: 0 findings | Risk-accepted for M4 (see section V14); upgrade tracked for T-056 |
| F-5 | Medium | Edge `http.Server` has `ReadHeaderTimeout` only: no `ReadTimeout`, `MaxHeaderBytes` or per-request body deadline, so a slow-body client can hold a connection and a goroutine (bodies are size-capped) | **Fixed** (T-056): `edge/internal/server/limits.go` sets `ReadHeaderTimeout` 10 s, `ReadTimeout` 30 s (whole request including body), `IdleTimeout` 60 s and `MaxHeaderBytes` 32 KiB; applied to the HTTPS, HTTP and HTTP/3 servers (`edge/internal/server/run.go`, `http3.go`) |
| F-6 | Medium | Sessions slide forever (7 d TTL renewed on use); no absolute lifetime and no "log out everywhere" | Risk-accepted for M4; Owner T-056 / next milestone |
| F-7 | Medium | The dashboard sends no CSP, `frame-ancestors`, HSTS, `Referrer-Policy` or `Permissions-Policy` (`dashboard/next.config.ts` has no `headers()`) | **Fixed** (T-056): CSP with a per-request nonce (`dashboard/src/proxy.ts`, `dashboard/src/lib/csp.ts`) and static headers from `dashboard/next.config.ts` `headers()`. Verified on a production build (`next build` + `next start`) on 2026-12-07; `/login` and `/` send: `Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-<per-request>' 'strict-dynamic'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'` (`'unsafe-eval'` only in development); `Strict-Transport-Security: max-age=31536000; includeSubDomains` (sent on every response, browsers ignore it over plain HTTP); `X-Content-Type-Options: nosniff`; `Referrer-Policy: same-origin`; `X-Frame-Options: DENY`; `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()` |
| F-8 | Medium | The shipped dev compose runs Redis and NATS without authentication or TLS (bound to 127.0.0.1) | Dev only; production requirements are in the runbook "Hardening" (Redis ACL/`requirepass` + TLS, NATS user/password + TLS, ClickHouse and Postgres strong passwords, no public ports). Owner Operator / T-054 (chart values) |
| F-9 | Low | `safeNext` (dev `/__ab/dev/as-ip` redirect target) tested for the letter "r" instead of carriage return | **Fixed** (`edge/internal/server/safenext_test.go`); dev-only route |
| F-10 | Low | Base images tag-pinned, not digest-pinned (`node:22-*`, `golang:1.26-alpine`, `distroless/static-debian12:nonroot`, `postgres:17`, `redis:7-alpine`, `nats:2-alpine`, `clickhouse-server:24.8`) | Risk-accepted; digest pinning is part of the release workflow (T-054) |
| F-11 | Low | Web Bot Auth directory fetch refused loopback/private/link-local only; CGNAT (100.64/10, a cloud-metadata range for some providers), benchmarking and reserved ranges were reachable by a hostile `Signature-Agent` host | **Fixed** (`decision/botauth` `TestNonPublicAddr`) |
| F-12 | Low | Privacy deletion removed `decision_events` only | **Fixed**: also conversions, login risk events, labels and the shared-address flag state (`api/test/t055-privacy.test.ts`) |
| F-13 | Info | `GET /docs` and `/v1/openapi.yaml` are public (they describe the API, not data) | Accepted |
| F-14 | Info | IPv6-mapped and CGNAT handling in the shared-address flag: a bot behind a CGNAT/residential address flagged every later device for 24 h | **Fixed** (per-device flag, `decision/signals/l1ip`, `edge/internal/server/flag.go`) |

Fixed in T-055 with tests: F-2, F-3 (token key), F-9, F-11, F-12, F-14. Fixed in T-056 (part 1): F-1, F-5, F-7. Open with a proposal or acceptance: F-3 (session secret), F-4, F-6, F-8, F-10, F-13.

## 1. Route x role table (generated from the route registrations in `api/src/modules/**`)

Role rank: viewer < member < admin < owner. "any" = any authenticated member of the org (viewer and up). "key scope" = the scope an API key needs (`api/src/lib/api-keys.ts requiredScope`); "session" = API keys are refused on that route (`api_key_not_allowed`). Rate limits are per client address hash unless noted.

| Method and path | Auth | Min role | API key scope | Notes |
|---|---|---|---|---|
| GET `/healthz` | none | | | liveness |
| GET `/docs`, `/v1/openapi.yaml` | none | | | F-13 |
| POST `/v1/auth/register` | none | | | 10/min |
| POST `/v1/auth/login` | none | | | 10/min; login risk (T-038) |
| POST `/v1/auth/login/totp` | none (pending login) | | | 10/min |
| POST `/v1/auth/accept-invite` | none (invite token) | | | 10/min |
| POST `/v1/auth/logout`, GET `/v1/auth/me` | session | any | session | |
| POST `/v1/auth/totp/setup`, `/enable`, `/disable` | session | any (own account) | session | 10/min |
| GET/POST `/v1/org/members`, PATCH `/v1/org/members/:userId` | session | admin | session | POST 20/min |
| DELETE `/v1/org/members/:userId` | session | self, or admin | session | last-owner guard in a transaction |
| GET/POST `/v1/api-keys`, DELETE `/v1/api-keys/:id` | session | admin | session | POST 20/min; harness scope only in dev |
| GET `/v1/audit-log` | session | admin | session | |
| GET `/v1/links`, `/v1/links/:id`, `/:id/qr` | session or key | any | `links:read` | |
| POST `/v1/links`, PATCH/DELETE `/v1/links/:id` | session or key | member | `links:write` | |
| GET `/v1/domains` | session | any | session | |
| POST `/v1/domains`, `/:id/verify`, DELETE `/:id` | session | admin | session | |
| GET `/v1/whitelist` | session or key | any | `whitelist:write` | key scope covers the whole prefix |
| POST/DELETE `/v1/whitelist` | session or key | admin | `whitelist:write` | |
| GET `/v1/alerts/rules`, `/channels`, `/events` | session or key | any | `alerts:write` | |
| POST/PATCH/DELETE `/v1/alerts/rules`, `/channels`, POST `/channels/:id/test` | session or key | admin | `alerts:write` | SSRF-guarded delivery |
| GET `/v1/analytics/*` (overview, timeseries, breakdown, decisions, signals, conversions, export, login-risk), `/v1/signals`, `/v1/stream/decisions` | session or key | any | `analytics:read` | all scoped by the caller's org |
| POST `/v1/analytics/labels` | session or key | member | harness scope (dev only) | |
| POST `/v1/conversions` | session or key | member | `conversions:write` | click id verified, same-org record required |
| POST `/v1/risk/login` | session or key | member | `risk:write` | per-org bucket for sessions |
| POST `/v1/privacy/delete` | session | admin (owner/admin) | session | org-scoped erasure |
| POST `/v1/abuse/reports` | none | | | 5/min per address |
| GET/PATCH `/v1/abuse/reports`, `/:id` | session | admin | session | org-scoped |
| GET/PATCH `/v1/admin/abuse/reports` | session | platform admin | session | `users.platformRole = admin` |
| GET `/v1/models`, POST `/models/:version/activate`, GET `/models/:version/shadow-metrics` | session | platform admin | session | |

Result: every state-changing route has either a role guard, an invite/secret token, or a rate limit and no data effect (register, abuse report). No route lets a key act above the creator's current role. M4 additions (`PATCH /org` pooling, domain TLS status) must follow the same pattern; check them at integration.

Public edge routes (all unauthenticated by design) and their limits: `/<slug>` (slug regex `[A-Za-z0-9_-]{1,64}`, `__ab` reserved), `/__ab/s/collect` (32 KB), `/__ab/s/nojs`, `/__ab/s/ping`, `/__ab/pat` (ticket), `/__ab/b/collect` (beacon cap), `/__ab/px` (pixel, click id MAC), `/__ab/hp/<token>` and `/__ab/d/<seed>` (HMAC), `/__ab/c/*` (challenge: PoW/puzzle bodies capped by `PowVerifyMaxBytes`), `/healthz`, `/readyz`, `/robots.txt`, `/favicon.ico`. `/__ab/dev/*` answers 404 unless `AB_ENV=dev`.

## 2. ASVS 4.0 level 2 items

### V1 Architecture, design and threat modelling
| ASVS | Requirement (short) | Status | Evidence | Owner |
|---|---|---|---|---|
| 1.1.2 | Threat modelling for every design change | Pass | `threat-model.md` (STRIDE per component and boundary) | T-055 |
| 1.2.1 | Unique low-privilege service identities | Partial | Containers run non-root (`edge/Dockerfile`, `api/Dockerfile`, `dashboard/Dockerfile`); shared DB superuser in dev compose | Operator |
| 1.4.x | Trusted enforcement points, server-side checks | Pass | `requireRole` and org scoping in the API; client-side code (sensor, dashboard) never decides | T-024a |
| 1.5.x | Input/output handling at trust boundaries | Pass | Zod schemas, `contracts/schemas`, per-route caps | T-020 |
| 1.6.x | Cryptographic architecture, key management | Partial | Secrets inventory and rotation in the runbook; `AB_SESSION_SECRET` rotation disruptive (F-3) | T-055 |
| 1.7.x | Logging architecture | Pass | Structured logs, ipHash only (`api/src/server.ts` serializers; edge `slog`) | T-021 |
| 1.14.x | Secure configuration, hardened builds | Partial | Distroless/non-root; no digest pinning (F-10) | T-054 |

### V2 Authentication
| ASVS | Requirement | Status | Evidence | Owner |
|---|---|---|---|---|
| 2.1.1-2.1.9 | Password length 12+ guidance, no composition rules, paste allowed, 64+ chars allowed | Partial | Minimum 10, maximum 256 (`modules/auth`); ASVS asks 12. Decision: keep 10 with HIBP; raise in the next milestone | T-024a |
| 2.1.7 | Breached-password check | Pass | `lib/hibp.ts` (k-anonymity, on in prod, fails open with a log line) | T-038 |
| 2.2.1-2.2.3 | Anti-automation, lock-out | Pass | Route rate limit 10/min, login risk engine (block at risk 80, account lock at 20 failures, IP lock only for stuffing) | T-038 |
| 2.4.1 | Passwords stored with an approved KDF | Pass | Argon2id 19 MiB, t=2, p=1 (`lib/password.ts`) | T-024a |
| 2.5.x | Credential recovery | N/A | No email-based reset in this version (invite flow only) | |
| 2.7.x | Out-of-band verifiers | N/A | | |
| 2.8.x | One-time (TOTP) verifiers | Pass | Time-step replay protection (`totpLastStep`), secret AES-GCM at rest, recovery codes keyed-HMAC; `api/test/totp.test.ts` | T-024a |
| 2.9.x | Cryptographic verifiers | N/A | No hardware keys | |
| 2.10.x | Service authentication | Partial | API keys hashed, scoped, rate limited; data-plane services unauthenticated by default (F-8) | Operator |

### V3 Session management
| 3.2.1 | New session on login | Pass | `startSession` mints a fresh Redis id | T-024a |
| 3.2.3 | Cookie attributes | Pass | `HttpOnly`, `SameSite=Lax`, `Secure` in prod, signed (`lib/login.ts`) | T-024a |
| 3.3.1 | Logout invalidates the session | Pass | `destroySession` on logout; role re-read per request so demotions apply immediately | T-024a |
| 3.3.2 | Re-authentication / absolute timeout | Gap | Sliding 7 d only (F-6) | T-056 |
| 3.4.x | CSRF protection | Pass | `SameSite=Lax` plus JSON-only API without foreign CORS | T-024a |
| 3.7.1 | Re-authentication for sensitive actions | Partial | TOTP disable needs a code; password change and key creation do not re-prompt | T-056 |

### V4 Access control
| 4.1.1-4.1.3 | Enforced on a trusted server layer, least privilege | Pass | Route table in section 1 | T-024a |
| 4.1.5 | Fail secure | Pass | Missing/invalid auth gives 401; unknown scope gives 403 | T-024a |
| 4.2.1 | IDOR protection | Pass | All reads/writes include `orgId`; cross-org tests (`links.test.ts`, `members.test.ts`, `t055-privacy.test.ts`) | T-024a |
| 4.3.1 | Admin interfaces protected | Pass | Platform-admin routes check `users.platformRole` | T-038 |

### V5 Validation, sanitisation, encoding
| 5.1.x | Input validation | Pass | Zod `strict()` bodies, UUID/URL validators, edge slug regex | T-020 |
| 5.2.x | Sanitisation, SSTI | Pass | No server-side templating of user data; sensor/challenge pages are fixed templates | T-032 |
| 5.3.x | Output encoding | Pass | React escaping; decoy pages escape link data | T-036 |
| 5.3.4 | SQL injection | Pass | Bound parameters everywhere (ClickHouse `{x:Type}`, Drizzle); only validated identifiers are interpolated | T-037 |
| 5.5.x | Deserialisation | Pass | JSON only with schema checks; no native object revival | |
| 5.1.5 | URL redirects and forwards limited to allow-listed targets | Pass | Redirects only to signed link configuration; dev `next` parameter path-only (F-9) | T-055 |

### V6 Stored cryptography
| 6.1.x | Sensitive data classified | Pass | `docs/privacy/dpia-notes.md` data inventory | T-055 |
| 6.2.x | Approved algorithms | Pass | AES-256-GCM, HMAC-SHA-256, Argon2id, HKDF-SHA-256, ECDSA P-256 for device keys | |
| 6.3.x | Random values | Pass | `crypto/rand`, `randomBytes`; rejection-sampled alphanumerics | |
| 6.4.x | Secret management | Partial | Environment/secret store; inventory and rotation documented; no vault integration | Operator |

### V7 Error handling and logging
| 7.1.1 | No credentials/PII in logs | Pass | Grep of `slog`/`log.*` calls found no secrets, raw IPs or UAs; request serializer strips query strings; privacy-delete log line holds ipHash only | T-055 |
| 7.2.x | Security events logged | Pass | `audit_log`, `apikey.use`, login risk events, decision events | T-038 |
| 7.4.1 | Generic error messages | Pass | 5xx body generic; edge answers uniform 404/302 | T-020 |

### V8 Data protection
| 8.1.x | Sensitive data minimised, cache controls | Pass | Hash-only storage, `Cache-Control: no-store` on edge responses | |
| 8.2.x | Client-side data protection | Pass | No storage of secrets in the browser; device id cookie signed random | |
| 8.3.x | Privacy: retention, deletion, notice | Pass | TTLs; erasure endpoint covers events, conversions, login risk, labels, flag state (F-12); templates in `docs/privacy/` | T-055 |

### V9 Communications
| 9.1.x | TLS on all connections | Partial | Edge terminates TLS (TLS 1.2+, HTTP/3); API/dashboard behind the operator's TLS terminator; internal links unencrypted by default (F-8) | Operator |
| 9.2.x | Server communications | Partial | ClickHouse/Postgres/Redis/NATS TLS is a deployment setting (runbook) | Operator |

### V10 Malicious code
| 10.2.x | No backdoors, time bombs, unauthorised calls | Pass | Review of outbound calls: ACME CA, HIBP, bot-auth directories (SSRF-guarded), webhooks (SSRF-guarded), intel feeds; none to project owners | T-055 |
| 10.3.x | Integrity of deployed code | Partial | Sensor bundles carry SRI; model files carry SHA-256; image provenance/SBOM in `release.yml` (T-054) | T-054 |

### V11 Business logic
| 11.1.x | Flow limits, anti-automation | Pass | Rate limits on registration, login, abuse reports, API keys; per-org report limits | |

### V12 Files and resources
| 12.x | Upload, SSRF, path traversal | Pass | No file upload; SSRF guards on the two outbound fetch paths; sensor bundle and model files read by fixed names with build-id regex | T-055 |

### V13 API and web service
| 13.1.x | Generic API security | Pass | OpenAPI contract tests (`contract.test.ts`), JSON-only, strict schemas | T-020 |
| 13.2.x | RESTful, CSRF, content-type checks | Pass | Fastify rejects non-JSON bodies on JSON routes | |
| 13.4.x | GraphQL | N/A | | |

### V14 Configuration
| 14.1.x | Build and deploy reproducible, secure | Partial | Multi-stage non-root images; dev defaults refused in prod (F-2); no digest pinning (F-10) | T-054 |
| 14.2.1 | Components up to date, no known vulnerabilities | Partial | `govulncheck`: only Go stdlib advisories (F-1), no module advisories. `npm audit --omit=dev`: dashboard, sensor, contracts clean; API zod/drizzle-orm advisories (F-4) | T-056 |
| 14.4.x | HTTP security headers | Done | API: `@fastify/helmet` defaults; edge pages: CSP with nonce, `nosniff`, `Referrer-Policy`; dashboard (F-7, fixed T-056): CSP with nonce, `frame-ancestors 'none'`, HSTS, `Referrer-Policy`, `Permissions-Policy`; edge HSTS (T-060, M5, architecture 18.5): `AB_EDGE_HSTS` (prod default `max-age=31536000`, dev off, `off` disables) on every TLS and HTTP/3 response, never on plain HTTP, tested for TLS, h3 and plain-HTTP absence | T-056, T-060 |
| 14.5.x | HTTP request header validation | Pass | Host normalisation (`config.NormalizeHost`), method checks, header size capped explicitly at `MaxHeaderBytes` 32 KiB (see F-5) | |

## 3. Dependency audit (run 2026-12-01)

- `govulncheck ./...` (v1.10.0, database as of the run date): 8 vulnerabilities, all in the Go standard library of toolchain go1.26.5 and fixed in go1.26.9 to go1.26.11 (F-1). No finding in third-party modules. Reachability: net/http server paths are used by the edge.
- `npm audit --omit=dev`, root workspace (covers api, sensor, harness, contracts): 10 high, all from the zod advisory (api, harness chain), the drizzle-orm identifier-escaping advisory, and the harness-only puppeteer-core chain (`extract-zip`, `basic-ftp`, `proxy-agent`). In `dashboard` (its own lock): 0. In `sensor` and `contracts/ts`: 0.
- Fix path: zod 3.x to 4.6.7+ and drizzle-orm to a patched release are semver-major for this code base and need their own change; the API is protected meanwhile by `bodyLimit` and does not build SQL identifiers from input. Harness findings do not ship.

## 4. Container hardening review

| Item | State |
|---|---|
| Edge image | distroless static, user `nonroot`, healthcheck, no shell |
| API image | `node:22-bookworm-slim`, user `node`, multi-stage, production deps only |
| Dashboard image | `node:22-alpine`, dedicated `app` user, standalone output |
| Compose ports | data stores bound to `127.0.0.1` through `AB_PRIVATE_BIND`; only edge ports are public |
| Missing | read-only root filesystem, `cap_drop: [ALL]`, `no-new-privileges`, resource limits, digest pinning. Proposed for the Helm chart (`securityContext`) and the prod compose example (T-054) |
