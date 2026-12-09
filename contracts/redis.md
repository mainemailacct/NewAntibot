# Redis contract

Mirrors `docs/architecture.md` §9. Prod uses DB 0; workers isolate with their own DB index (see `docs/tasks/_common.md`).
Go helpers: `internal/contract/keys.go`. TS helpers: `@antibot/contracts` (`contracts/ts/src/keys.ts`).

| Key / channel | Type | Writer → Reader | Content |
|---|---|---|---|
| `ab:link:{host}:{slug}` | STRING (JSON LinkConfig) | api → edge | `host` lowercased; shared default domain uses literal `_default` |
| `ab:linkid:{linkId}` | STRING | api | `"{host}:{slug}"` reverse index |
| `ab:link:clicks:{linkId}` | STRING int | edge (INCR) → api | counted on ALLOW/WHITELIST that reached a destination |
| `ab:domain:{host}` | STRING JSON | api → edge | `{"orgId":"…","verified":true,"defaultDecoyUrl":null}` |
| `ab:whitelist:cidrs:{orgId}` | SET | api → edge | CIDR strings (`1.2.3.4/32`, `2001:db8::/48`) of ONE org; applies only to that org's links. `{orgId}` = `_global` is a platform-wide set (ops only; never written through the org API). The legacy un-suffixed key `ab:whitelist:cidrs` is obsolete: the API deletes it on resync |
| `ab:whitelist:version` | STRING int | api INCR → edge polls every 5 s | global counter; on change the edge reloads all `ab:whitelist:cidrs:*` sets (SCAN) |
| `ab:config:version` | STRING int | api INCR on any link/domain change | |
| `ab:ip:flagged:{ipHash}` | STRING JSON, TTL 7 d | edge → edge | `{"reason":"…","risk":93.1,"ts":"…"}` written when Risk ≥ 90 and action is BOT |
| `ab:chal:used:{nonce}` | STRING, TTL 300 s | edge | challenge nonce replay guard (SET NX) |
| `ab:px:*` | various | edge (l1proxy) | proxy/velocity hot state, keyed by ipHash / fingerprint hash, all with TTL |
| channel `ab:config:events` | PUB/SUB | api → edge | `{"type":"link.upsert"\|"link.delete"\|"domain.upsert"\|"domain.delete"\|"whitelist.changed","host":"…","slug":"…","linkId":"…","orgId":"…"}` (`orgId` is set on `whitelist.changed`) |
| `ab:sensor:t:{tid}` | STRING JSON, TTL 90 s | edge (request phase) -> edge (sensor phase) | Snapshot of the phase-1 decision (`contract.SensorSnapshot`); read with `GETDEL` = single use (architecture 15.4) |
| `ab:sensor:js:{deviceId}` | STRING, TTL 120 s | edge | Set when the device fetched/revalidated the sensor script (`subres_js = seen`) |
| `ab:dh:{dh}` | HASH `{first,last,n,human,bot}`, TTL 30 d | edge (devhist) | Device history, `dh` = device hash (architecture 15.5) |
| `ab:dh:ips:{dh}` | HyperLogLog, TTL 24 h | edge (devhist) | ipHashes seen for a device hash |
| `ab:dh:byip:{ipHash}` | HyperLogLog, TTL 1 h | edge (devhist) | device hashes seen behind an ipHash |
| `ab:dh:flagged:{dh}` | STRING, TTL 30 d | edge (devhist) | device decided bot with Risk >= 90 |

Milestone 2 keys use the helpers in `internal/contract/sensor.go` / `contracts/ts/src/keys.ts`. Device hashes (`dh`) are HMAC outputs, never raw fingerprint components.

## Milestone 3 keys (architecture 16)

| Key | Type / TTL | Writer | Meaning |
|---|---|---|---|
| `ab:pow:{cid}` | STRING JSON `PowSnapshot`, TTL 120 s, `GETDEL` single use | edge | PoW challenge state: sensor snapshot fields + `prior`, `risk2`, `logOdds2`, `issuedMs`, `from` |
| `ab:kh:{kid}` | HASH `{first,last,n,days,human,bot}`, TTL 90 d | edge (keyhist) | Device-key history (`kid` = pseudonymous persistent id) |
| `ab:kh:dh:{kid}` | HyperLogLog, TTL 24 h | edge (keyhist) | device hashes seen with a kid |
| `ab:kh:ua:{kid}` | HyperLogLog, TTL 24 h | edge (keyhist) | UA families seen with a kid |
| `ab:pat:{tid}` | STRING, TTL 90 s | edge | a valid Private Access Token was presented for this sensor ticket |
| `ab:botauth:dir:{host}` | STRING JSON (JWKS), TTL = Cache-Control max-age clamped to 5 min - 24 h | edge | cached Web Bot Auth key directory |
| `ab:nav:d:{deviceId}` | ZSET (score ts ms, member `slugHash:rid`), TTL 10 min, trimmed to 200 | edge | per-device navigation history |
| `ab:nav:i:{ipHash}` | ZSET, same shape | edge | per-IP navigation history |
| `ab:nav:404:{ipHash}` | counter, TTL 10 min | edge | `not_found` responses per IP |
| `ab:hp:d:{deviceId}` / `ab:hp:k:{kid}` / `ab:hp:i:{ipHash}` | STRING, TTL 24 h | edge (honeypot/canary hit) | flag read by `signals/l8trap`; the IP key only for datacenter/hosting or residential after >= 2 distinct devices, never mobile/CGNAT/private |
| `ab:decoy:d:{deviceId}` | STRING, TTL 24 h | edge (`/__ab/d/*`) | device followed a generated decoy |
| `ab:cid:{rid}` | STRING JSON `{lid,org,dh,kid,did,iph,destHost,ts(ms)}`, TTL 7 d | edge | click-id record |
| `ab:cid:seen:{rid}` | STRING, TTL 7 d, `SET NX` | edge | one beacon per click id |
| `ab:model:active` | STRING JSON `{version,sha256,file,mode,activeOrgs}` | API (models) | active ML model; changes announced on `ab:config:events` `{"type":"model.changed"}` |
| `ab:login:spray:{org}:{pwFp}` | HyperLogLog of user hashes, TTL 1 h | API | password-spray counter (key derived from `AB_SESSION_SECRET`; never the password) |
| `ab:login:fu:{org}:{userHash}` / `ab:login:fi:{org}:{ipHash}` / `ab:login:dev:{org}:{userHash}` | counters / sets, TTL <= 1 h | API | failed-login velocity per account / per ipHash, devices seen per account (suggested layout for T-040/T-041; `ab:login:*` is the reserved prefix) |

Helpers: `internal/contract/m3.go` / `contracts/ts/src/m3.ts`. Tokens: PoW ticket `ab-pow-t1|`, click id `ab-cid-1|`, honeypot `ab-hp-1|` (formats in `contracts/test-vectors/tokens.json`).

Never put raw client IPs in keys: per-client keys use `ipHash` (see `contracts/test-vectors/iphash.json`).

## Propagation

- Whitelist (per org, CC-1): a request is whitelisted iff its IP is in `ab:whitelist:cidrs:{link.orgId}` or `ab:whitelist:cidrs:_global`. The edge reloads that org's set on `whitelist.changed{orgId}` **and** polls `ab:whitelist:version` every 5 s, so changes are effective in ≤ 10 s (requirement: 30 s).
- Link cache: in-memory TTL 5 s + pub/sub invalidation. The edge never reads Postgres.

## Examples

```
SET   ab:link:_default:abc123  '{"v":1,"id":"3f6c…","orgId":"9b2f…","host":"_default","slug":"abc123", …}'
SET   ab:linkid:3f6c1f0e-5a4b-4c1e-9d1a-0b6a7e2b9a01  "_default:abc123"
SET   ab:domain:go.brand.example  '{"orgId":"9b2f…","verified":true,"defaultDecoyUrl":null}'
SADD  ab:whitelist:cidrs:9b2f…  "203.0.113.0/24" "2001:db8::/48"
INCR  ab:whitelist:version
INCR  ab:config:version
PUBLISH ab:config:events '{"type":"link.upsert","host":"_default","slug":"abc123","linkId":"3f6c1f0e-5a4b-4c1e-9d1a-0b6a7e2b9a01"}'
PUBLISH ab:config:events '{"type":"whitelist.changed","orgId":"9b2f…"}'
SET   ab:ip:flagged:37957bf3207ca9bd9c237df1b0dc09a4 '{"reason":"datacenter+automation_lib","risk":93.1,"ts":"2026-11-24T18:00:00Z"}' EX 604800
SET   ab:chal:used:8f2a… 1 NX EX 300
```

LinkConfig JSON: `contracts/schemas/link-config.schema.json`; examples in `contracts/schemas/examples/`.
