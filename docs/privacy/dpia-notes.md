# DPIA notes (data protection impact assessment inputs)

For operators who must or want to document a DPIA (GDPR Art. 35) for ANTIBOT. It lists every stored field with purpose, retention, pseudonymisation and the deletion path, then the risk assessment inputs. It is a technical input, not a completed DPIA: the operator adds the context (who the visitors are, the legal basis, the balancing test). Companion: `privacy-notice-template.md`, `docs/security/threat-model.md`.

## 1. Processing overview

- **Nature:** an edge service in front of redirect links decides, per request, whether the visitor is a person or software, using network, protocol, browser and behaviour signals; an API stores decision events and conversions for analytics; the dashboard shows them to the operator's staff.
- **Scale:** per click one request event, optionally one sensor event, one challenge event, behaviour events and a conversion.
- **Data subjects:** visitors (the public) and the operator's dashboard users.
- **Special categories:** none collected. No names, emails, phone numbers or free text from visitors; no raw IP addresses in analytics.
- **Pseudonymisation:** IP addresses are replaced by `ipHash = HMAC-SHA256(AB_IP_HASH_KEY, canonical IP)[:32]`. Without the key the hash cannot be reversed or enumerated; with the key an IPv4 space can be enumerated, so the key is a protected secret (`docs/runbook.md`, key rotation: rotating `AB_IP_HASH_KEY` unlinks all earlier hashes, which is itself a privacy-positive reset).

## 2. Data inventory per field

Retention values are the shipped defaults: ClickHouse TTL `decision_events` 90 d, `conversions` 365 d, `login_risk_events` 90 d, rollup tables 400 d (aggregates, no hashes), `decision_labels` 365 d; Redis TTLs as stated. "Delete" shows the path that removes the data for one data subject.

### 2.1 `decision_events` (ClickHouse, every request/sensor/challenge/beacon/honeypot event)

| Field(s) | Purpose | Retention | Pseudonymisation / minimisation | Deletion path |
|---|---|---|---|---|
| `event_id`, `event_type`, `ts`, `phase` | Event identity and ordering | 90 d | None needed (no personal data) | Deleted with the row |
| `request_id` | Join the phases of one request; click attribution | 90 d | Random id | Row delete via `ip_hash` |
| `org_id`, `link_id`, `host`, `slug`, `dest_host` | Tenant scoping, reporting; `dest_host` is the host only, never path or query | 90 d | Not visitor data | Row delete |
| `action`, `outcome`, `risk`, `log_odds`, `mode`, `challenge_type`, `bot_action`, `category`, `is_human`, `verified_agent`, `whitelisted`, `signals`, `degraded`, `features`, `latency_us`, `engine_version`, `model_*`, `pow_ms`, `variant` | Decision record, analytics, model scoring and audit | 90 d | Derived scores; signal ids and numeric features only | Row delete |
| `country`, `asn`, `asn_class` | Reporting; network type is a bot-detection input | 90 d | Coarse (country level, AS number); no city or coordinates | Row delete |
| `device_type`, `os`, `browser`, `browser_major`, `in_app` | Reporting, bot detection | 90 d | Coarse families | Row delete |
| `ip_hash` | Link events of one address, rate/abuse analysis, erasure lookup | 90 d | Keyed hash (above) | `POST /v1/privacy/delete` by IP or hash |
| `ja4`, `ja3_hash`, `h2_fp`, `header_fp`, `tcp_os` | Protocol-level client fingerprints used to spot automation tools | 90 d | Hashes of protocol parameters; not unique to a person but can single out a browser build | Row delete via `ip_hash` |
| `ua_hash` | Group clients without storing the user agent | 90 d | First 16 hex chars of SHA-256 | Row delete |
| `device_hash` (sensor phase) | Recognise one browser across IPs (click-farm detection) | 90 d | Hash of coarse browser/GPU/canvas traits; no direct identifiers | Row delete via `ip_hash` of the same events |
| `sensor_ms`, `sensor_build`, behaviour `features` (beacon) | Detect scripted interaction | 90 d | Timings and counts only; no coordinates, no key content | Row delete |
| `kid` | Identifier of the visitor's device key (public key hash) | 90 d | Hash | Row delete |

### 2.2 Other ClickHouse tables

| Table, fields | Purpose | Retention | Pseudonymisation | Deletion path |
|---|---|---|---|---|
| `conversions`: `request_id`, `conversion_id`, `value`, `currency`, `source`, `link_id` | Attribute conversions to clicks; separate bot conversions | 365 d | No visitor identifier except the request id; `conversion_id` is operator-defined and must not contain personal data (documented in `api/README.md`) | `POST /v1/privacy/delete`: rows whose `request_id` belongs to the address hash |
| `login_risk_events`: `user_hash`, `ip_hash`, `device_id`, `ua_hash`, `pw_fp_hash`, `outcome`, `risk`, `flags`, `action` | Credential-stuffing detection for the operator's own login | 90 d | Keyed hashes (`user_hash` of the lower-cased username, `pw_fp_hash` password fingerprint that cannot be reversed); no raw username, IP or password | `POST /v1/privacy/delete`: rows with the `ip_hash` |
| `decision_labels`: `request_id`, `label`, `source`, `note` | Human labels for model evaluation | 365 d | `note` is operator text: do not enter personal data | `POST /v1/privacy/delete`: rows of the deleted requests |
| `decision_rollup*`, `decision_signal_rollup*` | Aggregated counters per hour and dimensions | 400 d | Aggregates only (no hashes) | Not personal data; not individually deletable |

### 2.3 Redis (hot state; all keys expire)

| Key family | Content | TTL | Pseudonymisation | Deletion path |
|---|---|---|---|---|
| `ab:ip:flagged:{ipHash}` | Reason, risk, time of an IP flag; for shared addresses the list of flagged device ids | 24 h (shared) or 7 d (data centre) | Hash key; device ids are random signed ids | Cleared by the erasure endpoint; expires |
| `ab:ip:flagcand:{ipHash}` | Corroboration set of device ids and UA families | 24 h | Hash key; random ids | Cleared by the erasure endpoint; expires |
| `ab:px:*` and counters keyed by `ipHash` / fingerprint hash | Velocity and proxy detection | Seconds to 7 d | Hash keys | Expire; erasure clears the flag keys |
| `ab:cid:{rid}` | Click record: link, org, device hash, key id, device cookie id, ipHash, destination host | 7 d | Hashes and random ids | Expires |
| `ab:pow:*`, `ab:chal:used:*`, nonces | Challenge state | Minutes | Random | Expire |
| `ab:hp:dk:{deviceId}` | Device cookie id to key id | 24 h | Random ids | Expires |
| `ab:pool:{kind}:{poolId}` (M4, contribute only) | Org tags that reported the same hashed address, device or key | 7 d | HMAC pool id and HMAC org tag under `AB_POOL_KEY` | Expires; disable `contribute` to stop writing |
| `ab:sess:{id}` | Dashboard session (user id, org, role) | 7 d sliding | Random id | Logout deletes it |

### 2.4 Postgres (operator's staff)
Email, display name, password hash (Argon2id), encrypted TOTP secret, recovery code HMACs, memberships, API key hashes, audit log (actor ids, actions, diffs without secrets). Retention: until the account is removed; the audit log is kept for accountability. Deletion: account removal through the member API; the audit log keeps the actor id (a pseudonym) for the accountability purpose.

### 2.5 Cookies and client-side storage

| Name | Content | Lifetime | Flags |
|---|---|---|---|
| `__ab_id` | Signed random device id | 1 year | `HttpOnly`, `Secure`, `SameSite=Lax` |
| `__ab_clr` | Signed clearance bound to ipHash/device | 30 min | `HttpOnly`, `Secure`, `SameSite=Lax` |
| `ab_session` (dashboard) | Signed session id | 7 d sliding | `HttpOnly`, `Secure` (prod), `SameSite=Lax` |

## 3. Necessity and proportionality
- **Purpose limitation:** the data is used for bot detection and the operator's campaign analytics only. The pooling feature is the one disclosure to other controllers and is opt-in per organisation.
- **Minimisation:** hashes instead of addresses, coarse device classes, no keystroke content, no page content, no cross-site identifiers. The sensor payload is processed and reduced to a device hash and signals.
- **Accuracy:** a detection can be wrong. Mitigations: every decision is explainable by listed signals; challenges give a person a path through; whitelists and shadow modes exist; the model is shadow-tested before activation; false-positive guardrails (architecture section 14).
- **Storage limitation:** TTLs above; shorten them when the operator can.
- **Transparency:** the privacy notice template covers each technique.

## 4. Risks to data subjects and measures

| Risk | Likelihood / severity | Measures | Residual |
|---|---|---|---|
| Re-identification of an IP hash by an insider with the key | Low / medium | Key held only by services; rotation procedure; deletion endpoint | Low |
| Fingerprint used to track a person across sites | Low / medium | Device hash is per operator deployment (keyed, not shared); pooling shares only hashed ids and only for confirmed automation | Low |
| False positive blocks or challenges a person | Medium / low to medium | Challenge before block in balanced mode; whitelists; the human path; metrics for challenge pass rate | Low to medium |
| Cross-tenant leakage | Low / high | Org scoping on every query; pooling keyed with org tags | Low |
| Breach of the stores | Low / medium | Pseudonymous data; network and auth hardening in the runbook; encryption at rest is an operator control | Medium until operator controls are in place |
| Over-retention | Medium / low | TTLs; erasure endpoint | Low |

## 5. Data subject requests
- **Access / portability:** the operator exports events with `GET /v1/analytics/export` for the relevant time window and keeps the rows whose `ip_hash` matches (compute the hash with `hashIp` from `@antibot/contracts` and the deployment key). Export is org-scoped.
- **Erasure:** `POST /v1/privacy/delete` with `{ "ip": "..." }` or `{ "ipHash": "..." }` (admin, session only). It deletes, for the calling organisation: decision events (all phases, including beacon and honeypot events), conversions and labels of those requests, login risk events, and clears `ab:ip:flagged:*` and `ab:ip:flagcand:*` for the hash. Redis keys that expire on their own (section 2.3) are not touched. Aggregated rollups are not personal data.
- **Objection / restriction:** add the visitor's address to the organisation whitelist (the request skips scoring) and run erasure.
- **Limits:** a person who has no stable address cannot be matched by hash. The operator should say so in the notice and ask for the address used on the date in question.

## 6. Open items for the operator
1. Name the legal basis per region and keep the balancing test.
2. Decide retention below the defaults where possible.
3. Decide pooling (`contribute`) and record the recipients.
3a. Decide whether to enable an external CAPTCHA provider (Turnstile, hCaptcha, reCAPTCHA). It is a third-party recipient of the visitor's IP address, browser data and cookies at the moment the check page is shown (architecture 18.2); it is opt-in per organisation and off by default. The edge stores only the provider name and verification status in `decision_events` (`captcha_provider`, `captcha_status`), never the response token; the secret key is stored AES-256-GCM encrypted (key derived from `AB_CAPTCHA_KEY`) and never returned by the API. Server-side verification sends no IP address. Record the provider as a sub-processor/recipient and the transfer mechanism.
4. Record sub-processors and transfer mechanisms.
5. Re-run this assessment when a new signal layer or storage is added.
