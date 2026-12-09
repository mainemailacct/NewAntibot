# Licence inventory

Generated 2026-12-01 from the module caches (`go list -deps` for the edge, decision and internal packages; `npm ls --omit=dev --all` for the root workspace and the dashboard) and the container image list. It is an engineering inventory, not legal advice: have counsel confirm the points marked "decision needed" before the first commercial release. Third-party notices for redistribution are in `THIRD_PARTY_NOTICES.md`.

## 1. Project licence
The repository `LICENSE` governs the project's own code. Nothing below forces a copyleft licence on it, with the two caveats in section 5.

## 2. Go modules (edge binary and decision packages)

| Module | Version | Licence |
|---|---|---|
| `github.com/beorn7/perks` | v1.0.1 | MIT |
| `github.com/cespare/xxhash/v2` | v2.3.0 | MIT |
| `github.com/cloudflare/circl` | v1.6.5 | BSD-3-Clause |
| `github.com/google/uuid` | v1.6.0 | BSD-3-Clause |
| `github.com/hashicorp/golang-lru/v2` | v2.0.7 | MPL-2.0 (file-level copyleft; unmodified use, no obligation beyond keeping the notice and offering the source of that module) |
| `github.com/klauspost/compress` | v1.20.4 | Apache-2.0 (and BSD-3-Clause for parts) |
| `github.com/mileusna/useragent` | v1.3.5 | MIT |
| `github.com/munnerz/goautoneg` | v0.0.0-20191010083416-a7dc8b61c822 | BSD-3-Clause |
| `github.com/nats-io/nats.go`, `nkeys`, `nuid` | v1.56.0, v0.4.17, v1.0.1 | Apache-2.0 |
| `github.com/oschwald/maxminddb-golang/v2` | v2.9.1 | ISC |
| `github.com/prometheus/client_golang`, `client_model`, `common` | v1.25.0, v0.6.3, v0.72.0 | Apache-2.0 |
| `github.com/redis/go-redis/v9` | v9.24.0 | BSD-2-Clause |
| `go.uber.org/atomic` | v1.12.0 | MIT |
| `go4.org/netipx` | v0.0.0-20231129151722-fdeea329fbba | BSD-3-Clause |
| `golang.org/x/crypto`, `net`, `sys`, `text` | v0.59.0, v0.63.0, v0.50.0, v0.44.0 | BSD-3-Clause |
| `google.golang.org/protobuf` | v1.36.12 | BSD-3-Clause |
| Go standard library | go1.26.x | BSD-3-Clause |

Test and tooling only (not in the shipped binary): `github.com/alicebob/miniredis/v2` (MIT), `github.com/nats-io/nats-server/v2` (Apache-2.0), `github.com/maxmind/mmdbwriter` (ISC), `github.com/santhosh-tekuri/jsonschema/v6` (Apache-2.0), `go.uber.org/goleak` (MIT), `github.com/yuin/gopher-lua` (MIT), `github.com/minio/highwayhash` (Apache-2.0), `github.com/antithesishq/antithesis-sdk-go` (MIT).
M4 additions (QUIC/HTTP/3 and ACME libraries, OpenTelemetry) are added at integration; the expected licences are MIT (quic-go), Apache-2.0 (OpenTelemetry, acme libraries). Re-run this inventory then (the T-054 release workflow generates an SBOM).

IP data: the MaxMind GeoLite2 / DB-IP databases the operator supplies carry their own terms (GeoLite2 EULA with attribution and no redistribution; DB-IP Lite: CC-BY-4.0 with attribution). The repository ships test fixtures only.

## 3. npm production dependencies (342 packages, root workspace plus dashboard)

| Licence | Packages |
|---|---|
| MIT | 247 |
| ISC | 37 |
| Apache-2.0 | 28 |
| BSD-3-Clause | 11 (d3-ease, fast-uri, ieee754, light-my-request, secure-json-parse, source-map(-js), tiny-lru, devtools-protocol) |
| BSD-2-Clause | 5 (escodegen, esprima, estraverse, esutils, extract-zip) |
| Unlicense | 2 (postgres, tweetnacl) |
| Apache-2.0 AND LGPL-3.0-or-later | 1 (`@img/sharp-*` platform packages, see section 5) |
| CC-BY-4.0 | 1 (caniuse-lite, browser data) |
| BlueOak-1.0.0, 0BSD | 1 each (graceful-fs, tslib) |
| (BSD-3-Clause OR GPL-2.0) | 1 (node-forge: choose BSD-3-Clause) |
| MIT AND ISC AND BSD-3-Clause | 1 (victory-vendor) |

No GPL, AGPL, SSPL or "commons clause" package is in the production trees. Dev-only packages (eslint, vitest, playwright, drizzle-kit, obfuscator) are not shipped except as build output; `javascript-obfuscator` (BSD-2-Clause) runs at build time and its output is not covered by its licence.

## 4. Container base images and services

| Image | Licence | Note |
|---|---|---|
| `gcr.io/distroless/static-debian12` | Apache-2.0 plus the Debian package licences inside (base-files, netbase, tzdata, ca-certificates: GPL/MPL/public domain; no copyleft code is linked into the project) | |
| `golang:1.26-alpine`, `node:22-alpine`, `node:22-bookworm-slim` (build and runtime) | Go BSD-3-Clause, Node MIT, Alpine/Debian packages under their own licences | Runtime layers: Debian/Alpine userland (GPL tools) are distributed unchanged inside the image |
| `postgres:17` | PostgreSQL licence (permissive) | |
| `nats:2-alpine` | Apache-2.0 | |
| `clickhouse/clickhouse-server:24.8` | Apache-2.0 | |
| `redis:7-alpine` | see section 5 | |
| Grafana, Prometheus, Tempo, OTel Collector (M4 observability profile) | AGPL-3.0 (Grafana, Tempo), Apache-2.0 (Prometheus, Collector) | AGPL applies to those services as run, not to this project; do not modify and expose them without reading AGPL section 13. Optional profile only |

## 5. Points that need a decision

1. **Redis 7 licence.** Redis up to 7.2.x is BSD-3-Clause. From 7.4 the core is dual-licensed RSALv2 / SSPLv1 (8.0 adds AGPLv3 as a third option). `redis:7-alpine` tracks the latest 7.x, so a rebuilt image is 7.4+ (RSALv2/SSPLv1). Using Redis as an internal component of a product is allowed under RSALv2, but offering Redis itself as a managed service to third parties is not. Options: pin `redis:7.2-alpine` (last BSD line, no longer receives fixes beyond its support window), use Valkey 7.2/8.x (BSD-3-Clause, wire-compatible; the code uses only standard commands), or run Redis 8 under AGPLv3 if the operator accepts it. Recommendation: Valkey for a hosted offering, `redis:7-alpine` acceptable for self-hosted internal use. The edge and API use go-redis/ioredis and need no change.
2. **sharp (LGPL-3.0-or-later libvips binaries).** `next/image` pulls `@img/sharp-*` and `@img/sharp-libvips-*` platform packages: sharp itself is Apache-2.0, the bundled libvips is LGPL-3.0-or-later and is dynamically loaded as a separate shared object. This is compatible with distribution if the notice is kept, the LGPL text is shipped (it is in `node_modules/@img/*/LICENSE` and copied into the standalone output) and users can replace the library. The dashboard does not use image optimisation features that require sharp; if you prefer to avoid the LGPL component, set `images.unoptimized: true` and omit the optional sharp packages (`npm install --omit=optional` in the dashboard image). Decision needed: keep (default) or remove.
3. **MPL-2.0 (`golang-lru`).** Only the files of that module are copyleft; unmodified use needs no source release of the project. Keep the notice in `THIRD_PARTY_NOTICES.md`.
4. **CC-BY-4.0 (`caniuse-lite`).** Build-time data used by Next.js; attribution is in the package.
5. **GeoIP and intel data** are operator-supplied and carry their own terms (section 2).
