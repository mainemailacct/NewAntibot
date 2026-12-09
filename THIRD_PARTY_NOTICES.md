# Third-party notices

ANTIBOT itself is released under the MIT License (see [LICENSE](LICENSE)). It depends on the third-party
components and data sets below, which remain under their own licences. Generated from `package-lock.json`
(production dependencies of all workspaces, development-only tools excluded), `go.mod` (`go-licenses report ./...`)
and the data sources used by `scripts/fetch-data.sh`. Re-generate when dependencies change.

## Items to be aware of

| Item | Licence | Where used | Note |
|---|---|---|---|
| `@img/sharp-libvips-*`, `@img/sharp-win32-*`, `@img/sharp-wasm32` (sharp 0.35.5, libvips) | LGPL-3.0-or-later (sharp itself: Apache-2.0) | optional native binaries pulled in by `next` (dashboard) for image optimisation; ends up in the dashboard image | Dynamically linked, unmodified prebuilt binaries; LGPL obligations (notice, relinking possibility) apply when distributing the dashboard image. The dashboard source does not import `next/image`; if LGPL must be avoided, set `images.unoptimized` and omit the optional sharp packages. |
| `node-forge` 1.4.4 | `(BSD-3-Clause OR GPL-2.0)` | via `selfsigned` in `testing/harness` only | Dual licence: use under BSD-3-Clause. Not part of the runtime images. |
| `github.com/hashicorp/golang-lru/v2` 2.0.7 | MPL-2.0 | edge / decision engine | File-level weak copyleft; unmodified use is fine, keep the notice. |
| `redis:7-alpine` Docker image (docker-compose.yml) | Redis 7.4+ is RSALv2/SSPLv1 (7.0-7.2: BSD-3-Clause; 8.x adds AGPLv3) | runtime service, pulled by the user, not redistributed in this repository | Pin `redis:7.2-alpine` or use Valkey (BSD-3-Clause) if a permissive licence is required. |
| FoxIO `ja4` repository test data | JA4 (TLS client) is BSD-3-Clause; other FoxIO "JA4+" parts and the sample pcaps use the FoxIO License 1.1 / third-party terms | `decision/fingerprint/tlsfp/testdata/ja4/*` | **Not distributed**: excluded from the public release (`export-ignore`); the dependent tests skip when it is absent. Regenerate locally with `scripts/fetch-ja4-vectors.sh` under FoxIO's terms. The code implements only JA4 (TLS client), not JA4H/JA4T/JA4S/JA4+. |

No GPL/AGPL/SSPL/BUSL or non-commercial licence was found among the production npm or Go dependencies themselves.

## Data sets (downloaded at install time by `scripts/fetch-data.sh`, never committed)

- **DB-IP Lite** (country, city, ASN): licensed under CC-BY-4.0. Attribution required: "IP Geolocation by DB-IP" (https://db-ip.com).
- **Tor exit list**: https://check.torproject.org/torbulkexitlist (public list published by the Tor Project).
- **FireHOL level 1** netset: https://github.com/firehol/blocklist-ipsets (see the repository for the terms of each list).
- **Spamhaus DROP** (v4/v6): https://www.spamhaus.org/drop/ (free for use by the network operator; check Spamhaus terms for redistribution).
- **monosans proxy list**: https://github.com/monosans/proxy-list.
- **Cloud and crawler IP ranges**: AWS (ip-ranges.amazonaws.com), Google Cloud (gstatic.com/ipranges/cloud.json), Oracle Cloud, DigitalOcean, Cloudflare (ips-v4/ips-v6), Googlebot / special crawlers / user-triggered fetchers (developers.google.com), Bingbot (bing.com/toolbox/bingbot.json), Applebot (search.developer.apple.com): published by the respective operators for exactly this purpose.
- **URLhaus hostfile** (abuse.ch), only when `AB_URLHAUS_FEED=1`: https://urlhaus.abuse.ch/ (CC0).
- **Google Safe Browsing**, only when `AB_GSB_API_KEY` is set: subject to the Google Safe Browsing API terms.

## Container images (pulled by `docker compose`, not redistributed here)

postgres:17 (PostgreSQL License), redis:7-alpine (see above), nats:2-alpine (Apache-2.0), clickhouse/clickhouse-server:24.8 (Apache-2.0).

## Go modules

| Module | Version | Licence | URL |
|---|---|---|---|
| github.com/beorn7/perks | v1.0.1 | MIT | https://github.com/beorn7/perks |
| github.com/cespare/xxhash/v2 | v2.3.0 | MIT | https://github.com/cespare/xxhash |
| github.com/google/uuid | v1.6.0 | BSD-3-Clause | https://github.com/google/uuid |
| github.com/hashicorp/golang-lru/v2 | v2.0.7 | MPL-2.0 (simplelru: BSD-3-Clause) | https://github.com/hashicorp/golang-lru |
| github.com/klauspost/compress | v1.20.4 | Apache-2.0 | https://github.com/klauspost/compress |
| github.com/maxmind/mmdbwriter (tests only) | v1.2.0 | Apache-2.0 | https://github.com/maxmind/mmdbwriter |
| github.com/mileusna/useragent | v1.3.5 | MIT | https://github.com/mileusna/useragent |
| github.com/munnerz/goautoneg | a7dc8b61c822 | BSD-3-Clause | https://github.com/munnerz/goautoneg |
| github.com/nats-io/nats.go | v1.56.0 | Apache-2.0 | https://github.com/nats-io/nats.go |
| github.com/nats-io/nkeys | v0.4.17 | Apache-2.0 | https://github.com/nats-io/nkeys |
| github.com/nats-io/nuid | v1.0.1 | Apache-2.0 | https://github.com/nats-io/nuid |
| github.com/oschwald/maxminddb-golang/v2 | v2.9.1 | ISC | https://github.com/oschwald/maxminddb-golang |
| github.com/prometheus/client_golang | v1.25.0 | Apache-2.0 (internal gddo: BSD-3-Clause) | https://github.com/prometheus/client_golang |
| github.com/prometheus/client_model | v0.6.3 | Apache-2.0 | https://github.com/prometheus/client_model |
| github.com/prometheus/common | v0.72.0 | Apache-2.0 | https://github.com/prometheus/common |
| github.com/redis/go-redis/v9 | v9.24.0 | BSD-2-Clause | https://github.com/redis/go-redis |
| go.uber.org/atomic | v1.12.0 | MIT | https://github.com/uber-go/atomic |
| go4.org/netipx | fdeea329fbba | BSD-3-Clause | https://github.com/go4org/netipx |
| golang.org/x/crypto | v0.59.0 | BSD-3-Clause | https://cs.opensource.google/go/x/crypto |
| golang.org/x/net | v0.63.0 | BSD-3-Clause | https://cs.opensource.google/go/x/net |
| golang.org/x/sys | v0.50.0 | BSD-3-Clause | https://cs.opensource.google/go/x/sys |
| golang.org/x/text | v0.44.0 | BSD-3-Clause | https://cs.opensource.google/go/x/text |
| google.golang.org/protobuf | v1.36.12 | BSD-3-Clause | https://github.com/protocolbuffers/protobuf-go |

The Go standard library is BSD-3-Clause.

## npm packages (production dependencies, all workspaces)

Licence summary: MIT 239, Apache-2.0 40+, ISC 32, BSD-3-Clause 11, BSD-2-Clause 5, 0BSD 2, Unlicense 2, CC-BY-4.0 1 (caniuse-lite, data), LGPL 14 (sharp-libvips binaries, optional, see above), 1 dual BSD/GPL (node-forge).

| Package | Version | Licence | URL |
|---|---|---|---|
| @clickhouse/client | 1.25.0 | Apache-2.0 | https://www.npmjs.com/package/@clickhouse/client |
| @emnapi/runtime | 1.11.3 | MIT (optional) | https://www.npmjs.com/package/@emnapi/runtime |
| @fastify/ajv-compiler | 4.0.8 | MIT | https://www.npmjs.com/package/@fastify/ajv-compiler |
| @fastify/autoload | 6.6.0 | MIT | https://www.npmjs.com/package/@fastify/autoload |
| @fastify/cookie | 11.1.5 | MIT | https://www.npmjs.com/package/@fastify/cookie |
| @fastify/deepmerge | 3.2.4 | MIT | https://www.npmjs.com/package/@fastify/deepmerge |
| @fastify/error | 4.3.0 | MIT | https://www.npmjs.com/package/@fastify/error |
| @fastify/fast-json-stringify-compiler | 5.2.0 | MIT | https://www.npmjs.com/package/@fastify/fast-json-stringify-compiler |
| @fastify/forwarded | 3.1.2 | MIT | https://www.npmjs.com/package/@fastify/forwarded |
| @fastify/helmet | 13.2.0 | MIT | https://www.npmjs.com/package/@fastify/helmet |
| @fastify/merge-json-schemas | 0.2.2 | MIT | https://www.npmjs.com/package/@fastify/merge-json-schemas |
| @fastify/proxy-addr | 5.1.3 | MIT | https://www.npmjs.com/package/@fastify/proxy-addr |
| @fastify/rate-limit | 10.3.0 | MIT | https://www.npmjs.com/package/@fastify/rate-limit |
| @fastify/sensible | 6.0.8 | MIT | https://www.npmjs.com/package/@fastify/sensible |
| @img/colour | 1.1.0 | MIT (optional) | https://www.npmjs.com/package/@img/colour |
| @img/sharp-darwin-arm64 | 0.35.5 | Apache-2.0 (optional) | https://www.npmjs.com/package/@img/sharp-darwin-arm64 |
| @img/sharp-darwin-x64 | 0.35.5 | Apache-2.0 (optional) | https://www.npmjs.com/package/@img/sharp-darwin-x64 |
| @img/sharp-freebsd-wasm32 | 0.35.5 | Apache-2.0 (optional) | https://www.npmjs.com/package/@img/sharp-freebsd-wasm32 |
| @img/sharp-libvips-darwin-arm64 | 1.3.4 | LGPL-3.0-or-later (optional) | https://www.npmjs.com/package/@img/sharp-libvips-darwin-arm64 |
| @img/sharp-libvips-darwin-x64 | 1.3.4 | LGPL-3.0-or-later (optional) | https://www.npmjs.com/package/@img/sharp-libvips-darwin-x64 |
| @img/sharp-libvips-linux-arm | 1.3.4 | LGPL-3.0-or-later (optional) | https://www.npmjs.com/package/@img/sharp-libvips-linux-arm |
| @img/sharp-libvips-linux-arm64 | 1.3.4 | LGPL-3.0-or-later (optional) | https://www.npmjs.com/package/@img/sharp-libvips-linux-arm64 |
| @img/sharp-libvips-linux-ppc64 | 1.3.4 | LGPL-3.0-or-later (optional) | https://www.npmjs.com/package/@img/sharp-libvips-linux-ppc64 |
| @img/sharp-libvips-linux-riscv64 | 1.3.4 | LGPL-3.0-or-later (optional) | https://www.npmjs.com/package/@img/sharp-libvips-linux-riscv64 |
| @img/sharp-libvips-linux-s390x | 1.3.4 | LGPL-3.0-or-later (optional) | https://www.npmjs.com/package/@img/sharp-libvips-linux-s390x |
| @img/sharp-libvips-linux-x64 | 1.3.4 | LGPL-3.0-or-later (optional) | https://www.npmjs.com/package/@img/sharp-libvips-linux-x64 |
| @img/sharp-libvips-linuxmusl-arm64 | 1.3.4 | LGPL-3.0-or-later (optional) | https://www.npmjs.com/package/@img/sharp-libvips-linuxmusl-arm64 |
| @img/sharp-libvips-linuxmusl-x64 | 1.3.4 | LGPL-3.0-or-later (optional) | https://www.npmjs.com/package/@img/sharp-libvips-linuxmusl-x64 |
| @img/sharp-linux-arm | 0.35.5 | Apache-2.0 (optional) | https://www.npmjs.com/package/@img/sharp-linux-arm |
| @img/sharp-linux-arm64 | 0.35.5 | Apache-2.0 (optional) | https://www.npmjs.com/package/@img/sharp-linux-arm64 |
| @img/sharp-linux-ppc64 | 0.35.5 | Apache-2.0 (optional) | https://www.npmjs.com/package/@img/sharp-linux-ppc64 |
| @img/sharp-linux-riscv64 | 0.35.5 | Apache-2.0 (optional) | https://www.npmjs.com/package/@img/sharp-linux-riscv64 |
| @img/sharp-linux-s390x | 0.35.5 | Apache-2.0 (optional) | https://www.npmjs.com/package/@img/sharp-linux-s390x |
| @img/sharp-linux-x64 | 0.35.5 | Apache-2.0 (optional) | https://www.npmjs.com/package/@img/sharp-linux-x64 |
| @img/sharp-linuxmusl-arm64 | 0.35.5 | Apache-2.0 (optional) | https://www.npmjs.com/package/@img/sharp-linuxmusl-arm64 |
| @img/sharp-linuxmusl-x64 | 0.35.5 | Apache-2.0 (optional) | https://www.npmjs.com/package/@img/sharp-linuxmusl-x64 |
| @img/sharp-wasm32 | 0.35.5 | Apache-2.0 AND LGPL-3.0-or-later AND MIT (optional) | https://www.npmjs.com/package/@img/sharp-wasm32 |
| @img/sharp-webcontainers-wasm32 | 0.35.5 | Apache-2.0 (optional) | https://www.npmjs.com/package/@img/sharp-webcontainers-wasm32 |
| @img/sharp-win32-arm64 | 0.35.5 | Apache-2.0 AND LGPL-3.0-or-later (optional) | https://www.npmjs.com/package/@img/sharp-win32-arm64 |
| @img/sharp-win32-ia32 | 0.35.5 | Apache-2.0 AND LGPL-3.0-or-later (optional) | https://www.npmjs.com/package/@img/sharp-win32-ia32 |
| @img/sharp-win32-x64 | 0.35.5 | Apache-2.0 AND LGPL-3.0-or-later (optional) | https://www.npmjs.com/package/@img/sharp-win32-x64 |
| @ioredis/commands | 1.10.0 | MIT | https://www.npmjs.com/package/@ioredis/commands |
| @lukeed/ms | 2.0.2 | MIT | https://www.npmjs.com/package/@lukeed/ms |
| @next/env | 16.4.6 | MIT | https://www.npmjs.com/package/@next/env |
| @next/swc-darwin-arm64 | 16.4.6 | MIT (optional) | https://www.npmjs.com/package/@next/swc-darwin-arm64 |
| @next/swc-darwin-x64 | 16.4.6 | MIT (optional) | https://www.npmjs.com/package/@next/swc-darwin-x64 |
| @next/swc-linux-arm64-gnu | 16.4.6 | MIT (optional) | https://www.npmjs.com/package/@next/swc-linux-arm64-gnu |
| @next/swc-linux-arm64-musl | 16.4.6 | MIT (optional) | https://www.npmjs.com/package/@next/swc-linux-arm64-musl |
| @next/swc-linux-x64-gnu | 16.4.6 | MIT (optional) | https://www.npmjs.com/package/@next/swc-linux-x64-gnu |
| @next/swc-linux-x64-musl | 16.4.6 | MIT (optional) | https://www.npmjs.com/package/@next/swc-linux-x64-musl |
| @next/swc-win32-arm64-msvc | 16.4.6 | MIT (optional) | https://www.npmjs.com/package/@next/swc-win32-arm64-msvc |
| @next/swc-win32-x64-msvc | 16.4.6 | MIT (optional) | https://www.npmjs.com/package/@next/swc-win32-x64-msvc |
| @node-rs/argon2 | 2.2.2 | MIT | https://www.npmjs.com/package/@node-rs/argon2 |
| @node-rs/argon2-android-arm-eabi | 2.2.2 | MIT (optional) | https://www.npmjs.com/package/@node-rs/argon2-android-arm-eabi |
| @node-rs/argon2-android-arm64 | 2.2.2 | MIT (optional) | https://www.npmjs.com/package/@node-rs/argon2-android-arm64 |
| @node-rs/argon2-darwin-arm64 | 2.2.2 | MIT (optional) | https://www.npmjs.com/package/@node-rs/argon2-darwin-arm64 |
| @node-rs/argon2-darwin-x64 | 2.2.2 | MIT (optional) | https://www.npmjs.com/package/@node-rs/argon2-darwin-x64 |
| @node-rs/argon2-freebsd-x64 | 2.2.2 | MIT (optional) | https://www.npmjs.com/package/@node-rs/argon2-freebsd-x64 |
| @node-rs/argon2-linux-arm-gnueabihf | 2.2.2 | MIT (optional) | https://www.npmjs.com/package/@node-rs/argon2-linux-arm-gnueabihf |
| @node-rs/argon2-linux-arm64-gnu | 2.2.2 | MIT (optional) | https://www.npmjs.com/package/@node-rs/argon2-linux-arm64-gnu |
| @node-rs/argon2-linux-arm64-musl | 2.2.2 | MIT (optional) | https://www.npmjs.com/package/@node-rs/argon2-linux-arm64-musl |
| @node-rs/argon2-linux-x64-gnu | 2.2.2 | MIT (optional) | https://www.npmjs.com/package/@node-rs/argon2-linux-x64-gnu |
| @node-rs/argon2-linux-x64-musl | 2.2.2 | MIT (optional) | https://www.npmjs.com/package/@node-rs/argon2-linux-x64-musl |
| @node-rs/argon2-win32-arm64-msvc | 2.2.2 | MIT (optional) | https://www.npmjs.com/package/@node-rs/argon2-win32-arm64-msvc |
| @node-rs/argon2-win32-ia32-msvc | 2.2.2 | MIT (optional) | https://www.npmjs.com/package/@node-rs/argon2-win32-ia32-msvc |
| @node-rs/argon2-win32-x64-msvc | 2.2.2 | MIT (optional) | https://www.npmjs.com/package/@node-rs/argon2-win32-x64-msvc |
| @opentelemetry/api | 1.9.0 | Apache-2.0 | https://www.npmjs.com/package/@opentelemetry/api |
| @pinojs/redact | 0.4.0 | MIT | https://www.npmjs.com/package/@pinojs/redact |
| @playwright/test | 1.65.1 | Apache-2.0 | https://www.npmjs.com/package/@playwright/test |
| @puppeteer/browsers | 2.13.2 | Apache-2.0 | https://www.npmjs.com/package/@puppeteer/browsers |
| @puppeteer/browsers | 2.6.1 | Apache-2.0 | https://www.npmjs.com/package/@puppeteer/browsers |
| @reduxjs/toolkit | 2.15.0 | MIT | https://www.npmjs.com/package/@reduxjs/toolkit |
| @standard-schema/spec | 1.1.0 | MIT | https://www.npmjs.com/package/@standard-schema/spec |
| @standard-schema/utils | 0.3.0 | MIT | https://www.npmjs.com/package/@standard-schema/utils |
| @swc/helpers | 0.5.23 | Apache-2.0 | https://www.npmjs.com/package/@swc/helpers |
| @tootallnate/quickjs-emscripten | 0.23.0 | MIT | https://www.npmjs.com/package/@tootallnate/quickjs-emscripten |
| @types/d3-array | 3.2.2 | MIT | https://www.npmjs.com/package/@types/d3-array |
| @types/d3-color | 3.1.3 | MIT | https://www.npmjs.com/package/@types/d3-color |
| @types/d3-ease | 3.0.2 | MIT | https://www.npmjs.com/package/@types/d3-ease |
| @types/d3-interpolate | 3.0.4 | MIT | https://www.npmjs.com/package/@types/d3-interpolate |
| @types/d3-path | 3.1.1 | MIT | https://www.npmjs.com/package/@types/d3-path |
| @types/d3-scale | 4.0.9 | MIT | https://www.npmjs.com/package/@types/d3-scale |
| @types/d3-shape | 3.2.0 | MIT | https://www.npmjs.com/package/@types/d3-shape |
| @types/d3-time | 3.0.4 | MIT | https://www.npmjs.com/package/@types/d3-time |
| @types/d3-timer | 3.0.2 | MIT | https://www.npmjs.com/package/@types/d3-timer |
| @types/node | 22.20.5 | MIT | https://www.npmjs.com/package/@types/node |
| @types/node-forge | 1.3.14 | MIT | https://www.npmjs.com/package/@types/node-forge |
| @types/react | 19.3.1 | MIT | https://www.npmjs.com/package/@types/react |
| @types/use-sync-external-store | 0.0.6 | MIT | https://www.npmjs.com/package/@types/use-sync-external-store |
| @types/yauzl | 2.10.3 | MIT (optional) | https://www.npmjs.com/package/@types/yauzl |
| abstract-logging | 2.0.1 | MIT | https://www.npmjs.com/package/abstract-logging |
| agent-base | 6.0.2 | MIT | https://www.npmjs.com/package/agent-base |
| agent-base | 7.1.4 | MIT | https://www.npmjs.com/package/agent-base |
| ajv | 8.20.0 | MIT | https://www.npmjs.com/package/ajv |
| ajv-formats | 3.0.1 | MIT | https://www.npmjs.com/package/ajv-formats |
| ansi-regex | 5.0.1 | MIT | https://www.npmjs.com/package/ansi-regex |
| ansi-styles | 4.3.0 | MIT | https://www.npmjs.com/package/ansi-styles |
| ast-types | 0.13.4 | MIT | https://www.npmjs.com/package/ast-types |
| asynckit | 0.4.0 | MIT | https://www.npmjs.com/package/asynckit |
| atomic-sleep | 1.0.0 | MIT | https://www.npmjs.com/package/atomic-sleep |
| avvio | 9.3.1 | MIT | https://www.npmjs.com/package/avvio |
| axios | 1.21.1 | MIT | https://www.npmjs.com/package/axios |
| b4a | 1.9.0 | Apache-2.0 | https://www.npmjs.com/package/b4a |
| bare-buffer | 3.7.3 | Apache-2.0 | https://www.npmjs.com/package/bare-buffer |
| bare-events | 2.9.2 | Apache-2.0 | https://www.npmjs.com/package/bare-events |
| bare-fs | 4.8.7 | Apache-2.0 | https://www.npmjs.com/package/bare-fs |
| bare-path | 3.1.3 | Apache-2.0 | https://www.npmjs.com/package/bare-path |
| bare-stream | 2.13.4 | Apache-2.0 | https://www.npmjs.com/package/bare-stream |
| bare-url | 2.5.8 | Apache-2.0 | https://www.npmjs.com/package/bare-url |
| base64-js | 1.5.1 | MIT | https://www.npmjs.com/package/base64-js |
| baseline-browser-mapping | 2.11.39 | Apache-2.0 | https://www.npmjs.com/package/baseline-browser-mapping |
| basic-ftp | 5.3.1 | MIT | https://www.npmjs.com/package/basic-ftp |
| bintrees | 1.0.2 | MIT | https://www.npmjs.com/package/bintrees |
| buffer | 5.7.1 | MIT | https://www.npmjs.com/package/buffer |
| buffer-crc32 | 0.2.13 | MIT | https://www.npmjs.com/package/buffer-crc32 |
| call-bind-apply-helpers | 1.0.2 | MIT | https://www.npmjs.com/package/call-bind-apply-helpers |
| camelcase | 5.3.1 | MIT | https://www.npmjs.com/package/camelcase |
| caniuse-lite | 1.0.30001828 | CC-BY-4.0 | https://www.npmjs.com/package/caniuse-lite |
| chromium-bidi | 0.11.0 | Apache-2.0 | https://www.npmjs.com/package/chromium-bidi |
| client-only | 0.0.1 | MIT | https://www.npmjs.com/package/client-only |
| cliui | 6.0.0 | ISC | https://www.npmjs.com/package/cliui |
| cliui | 8.0.1 | ISC | https://www.npmjs.com/package/cliui |
| cliui | 8.0.1 | ISC | https://www.npmjs.com/package/cliui |
| clsx | 2.1.1 | MIT | https://www.npmjs.com/package/clsx |
| cluster-key-slot | 1.1.1 | Apache-2.0 | https://www.npmjs.com/package/cluster-key-slot |
| color-convert | 2.0.1 | MIT | https://www.npmjs.com/package/color-convert |
| color-name | 1.1.4 | MIT | https://www.npmjs.com/package/color-name |
| combined-stream | 1.0.8 | MIT | https://www.npmjs.com/package/combined-stream |
| content-type | 2.1.0 | MIT | https://www.npmjs.com/package/content-type |
| cookie | 2.0.2 | MIT | https://www.npmjs.com/package/cookie |
| cookie | 2.0.2 | MIT | https://www.npmjs.com/package/cookie |
| csstype | 3.2.3 | MIT | https://www.npmjs.com/package/csstype |
| d3-array | 3.2.5 | ISC | https://www.npmjs.com/package/d3-array |
| d3-color | 3.1.1 | ISC | https://www.npmjs.com/package/d3-color |
| d3-ease | 3.0.2 | BSD-3-Clause | https://www.npmjs.com/package/d3-ease |
| d3-format | 3.1.3 | ISC | https://www.npmjs.com/package/d3-format |
| d3-interpolate | 3.0.2 | ISC | https://www.npmjs.com/package/d3-interpolate |
| d3-path | 3.1.1 | ISC | https://www.npmjs.com/package/d3-path |
| d3-scale | 4.0.3 | ISC | https://www.npmjs.com/package/d3-scale |
| d3-shape | 3.2.1 | ISC | https://www.npmjs.com/package/d3-shape |
| d3-time | 3.1.1 | ISC | https://www.npmjs.com/package/d3-time |
| d3-time-format | 4.1.1 | ISC | https://www.npmjs.com/package/d3-time-format |
| d3-timer | 3.0.2 | ISC | https://www.npmjs.com/package/d3-timer |
| data-uri-to-buffer | 6.0.2 | MIT | https://www.npmjs.com/package/data-uri-to-buffer |
| debug | 4.4.3 | MIT | https://www.npmjs.com/package/debug |
| decamelize | 1.2.0 | MIT | https://www.npmjs.com/package/decamelize |
| decimal.js-light | 2.5.1 | MIT | https://www.npmjs.com/package/decimal.js-light |
| degenerator | 5.0.1 | MIT | https://www.npmjs.com/package/degenerator |
| delayed-stream | 1.0.0 | MIT | https://www.npmjs.com/package/delayed-stream |
| denque | 2.1.0 | Apache-2.0 | https://www.npmjs.com/package/denque |
| depd | 2.0.0 | MIT | https://www.npmjs.com/package/depd |
| dequal | 2.0.3 | MIT | https://www.npmjs.com/package/dequal |
| detect-libc | 2.1.2 | Apache-2.0 | https://www.npmjs.com/package/detect-libc |
| devtools-protocol | 0.0.1367902 | BSD-3-Clause | https://www.npmjs.com/package/devtools-protocol |
| dijkstrajs | 1.0.3 | MIT | https://www.npmjs.com/package/dijkstrajs |
| drizzle-orm | 0.36.4 | Apache-2.0 | https://www.npmjs.com/package/drizzle-orm |
| dunder-proto | 1.0.1 | MIT | https://www.npmjs.com/package/dunder-proto |
| emoji-regex | 8.0.0 | MIT | https://www.npmjs.com/package/emoji-regex |
| end-of-stream | 1.4.5 | MIT | https://www.npmjs.com/package/end-of-stream |
| es-define-property | 1.0.1 | MIT | https://www.npmjs.com/package/es-define-property |
| es-errors | 1.3.0 | MIT | https://www.npmjs.com/package/es-errors |
| es-object-atoms | 1.1.2 | MIT | https://www.npmjs.com/package/es-object-atoms |
| es-set-tostringtag | 2.1.0 | MIT | https://www.npmjs.com/package/es-set-tostringtag |
| es-toolkit | 1.53.2 | MIT | https://www.npmjs.com/package/es-toolkit |
| escalade | 3.2.0 | MIT | https://www.npmjs.com/package/escalade |
| escodegen | 2.1.0 | BSD-2-Clause | https://www.npmjs.com/package/escodegen |
| esprima | 4.0.1 | BSD-2-Clause | https://www.npmjs.com/package/esprima |
| estraverse | 5.3.0 | BSD-2-Clause | https://www.npmjs.com/package/estraverse |
| esutils | 2.0.3 | BSD-2-Clause | https://www.npmjs.com/package/esutils |
| eventemitter3 | 5.0.4 | MIT | https://www.npmjs.com/package/eventemitter3 |
| events-universal | 1.0.1 | Apache-2.0 | https://www.npmjs.com/package/events-universal |
| extract-zip | 2.0.1 | BSD-2-Clause | https://www.npmjs.com/package/extract-zip |
| fast-decode-uri-component | 1.0.1 | MIT | https://www.npmjs.com/package/fast-decode-uri-component |
| fast-deep-equal | 3.1.3 | MIT | https://www.npmjs.com/package/fast-deep-equal |
| fast-fifo | 1.3.2 | MIT | https://www.npmjs.com/package/fast-fifo |
| fast-json-stringify | 7.3.10 | MIT | https://www.npmjs.com/package/fast-json-stringify |
| fast-querystring | 1.1.2 | MIT | https://www.npmjs.com/package/fast-querystring |
| fast-uri | 3.1.9 | BSD-3-Clause | https://www.npmjs.com/package/fast-uri |
| fast-uri | 4.2.4 | BSD-3-Clause | https://www.npmjs.com/package/fast-uri |
| fast-uri | 4.2.4 | BSD-3-Clause | https://www.npmjs.com/package/fast-uri |
| fastify | 5.12.8 | MIT | https://www.npmjs.com/package/fastify |
| fastify-plugin | 5.1.0 | MIT | https://www.npmjs.com/package/fastify-plugin |
| fastify-plugin | 6.0.1 | MIT | https://www.npmjs.com/package/fastify-plugin |
| fastify-plugin | 6.0.1 | MIT | https://www.npmjs.com/package/fastify-plugin |
| fastify-plugin | 6.0.1 | MIT | https://www.npmjs.com/package/fastify-plugin |
| fastq | 1.20.3 | ISC | https://www.npmjs.com/package/fastq |
| fd-slicer | 1.1.0 | MIT | https://www.npmjs.com/package/fd-slicer |
| find-my-way | 9.10.2 | MIT | https://www.npmjs.com/package/find-my-way |
| find-up | 4.1.0 | MIT | https://www.npmjs.com/package/find-up |
| follow-redirects | 1.16.3 | MIT | https://www.npmjs.com/package/follow-redirects |
| form-data | 4.0.6 | MIT | https://www.npmjs.com/package/form-data |
| forwarded | 0.2.0 | MIT | https://www.npmjs.com/package/forwarded |
| function-bind | 1.1.2 | MIT | https://www.npmjs.com/package/function-bind |
| get-caller-file | 2.0.5 | ISC | https://www.npmjs.com/package/get-caller-file |
| get-intrinsic | 1.3.0 | MIT | https://www.npmjs.com/package/get-intrinsic |
| get-proto | 1.0.1 | MIT | https://www.npmjs.com/package/get-proto |
| get-stream | 5.2.0 | MIT | https://www.npmjs.com/package/get-stream |
| get-uri | 6.0.5 | MIT | https://www.npmjs.com/package/get-uri |
| gopd | 1.2.0 | MIT | https://www.npmjs.com/package/gopd |
| has-symbols | 1.1.0 | MIT | https://www.npmjs.com/package/has-symbols |
| has-tostringtag | 1.0.2 | MIT | https://www.npmjs.com/package/has-tostringtag |
| hasown | 2.0.4 | MIT | https://www.npmjs.com/package/hasown |
| helmet | 8.3.0 | MIT | https://www.npmjs.com/package/helmet |
| http-errors | 2.0.1 | MIT | https://www.npmjs.com/package/http-errors |
| http-proxy-agent | 7.0.2 | MIT | https://www.npmjs.com/package/http-proxy-agent |
| https-proxy-agent | 5.0.1 | MIT | https://www.npmjs.com/package/https-proxy-agent |
| https-proxy-agent | 7.0.6 | MIT | https://www.npmjs.com/package/https-proxy-agent |
| ieee754 | 1.2.1 | BSD-3-Clause | https://www.npmjs.com/package/ieee754 |
| immer | 11.2.10 | MIT | https://www.npmjs.com/package/immer |
| inherits | 2.0.4 | ISC | https://www.npmjs.com/package/inherits |
| internmap | 2.0.3 | ISC | https://www.npmjs.com/package/internmap |
| ioredis | 5.11.1 | MIT | https://www.npmjs.com/package/ioredis |
| ip-address | 10.7.6 | MIT | https://www.npmjs.com/package/ip-address |
| ipaddr.js | 2.5.0 | MIT | https://www.npmjs.com/package/ipaddr.js |
| is-fullwidth-code-point | 3.0.0 | MIT | https://www.npmjs.com/package/is-fullwidth-code-point |
| json-schema-ref-resolver | 3.0.1 | MIT | https://www.npmjs.com/package/json-schema-ref-resolver |
| json-schema-traverse | 1.0.0 | MIT | https://www.npmjs.com/package/json-schema-traverse |
| light-my-request | 6.8.1 | BSD-3-Clause | https://www.npmjs.com/package/light-my-request |
| locate-path | 5.0.0 | MIT | https://www.npmjs.com/package/locate-path |
| lru-cache | 7.18.3 | ISC | https://www.npmjs.com/package/lru-cache |
| math-intrinsics | 1.1.0 | MIT | https://www.npmjs.com/package/math-intrinsics |
| maxmind | 4.3.29 | MIT | https://www.npmjs.com/package/maxmind |
| media-typer | 1.1.1 | MIT | https://www.npmjs.com/package/media-typer |
| mime-db | 1.52.0 | MIT | https://www.npmjs.com/package/mime-db |
| mime-db | 1.54.0 | MIT | https://www.npmjs.com/package/mime-db |
| mime-types | 2.1.35 | MIT | https://www.npmjs.com/package/mime-types |
| mime-types | 3.0.2 | MIT | https://www.npmjs.com/package/mime-types |
| mitt | 3.0.1 | MIT | https://www.npmjs.com/package/mitt |
| mmdb-lib | 2.2.1 | MIT | https://www.npmjs.com/package/mmdb-lib |
| ms | 2.1.3 | MIT | https://www.npmjs.com/package/ms |
| nanoid | 3.3.20 | MIT | https://www.npmjs.com/package/nanoid |
| nats | 2.29.3 | Apache-2.0 | https://www.npmjs.com/package/nats |
| netmask | 2.1.2 | MIT | https://www.npmjs.com/package/netmask |
| next | 16.4.6 | MIT | https://www.npmjs.com/package/next |
| nkeys.js | 1.1.0 | Apache-2.0 | https://www.npmjs.com/package/nkeys.js |
| node-forge | 1.4.4 | (BSD-3-Clause OR GPL-2.0) | https://www.npmjs.com/package/node-forge |
| on-exit-leak-free | 2.1.2 | MIT | https://www.npmjs.com/package/on-exit-leak-free |
| once | 1.4.0 | ISC | https://www.npmjs.com/package/once |
| openapi-fetch | 0.17.0 | MIT | https://www.npmjs.com/package/openapi-fetch |
| openapi-typescript-helpers | 0.1.0 | MIT | https://www.npmjs.com/package/openapi-typescript-helpers |
| p-limit | 2.3.0 | MIT | https://www.npmjs.com/package/p-limit |
| p-locate | 4.1.0 | MIT | https://www.npmjs.com/package/p-locate |
| p-try | 2.2.0 | MIT | https://www.npmjs.com/package/p-try |
| pac-proxy-agent | 7.2.0 | MIT | https://www.npmjs.com/package/pac-proxy-agent |
| pac-resolver | 7.0.1 | MIT | https://www.npmjs.com/package/pac-resolver |
| path-exists | 4.0.0 | MIT | https://www.npmjs.com/package/path-exists |
| pend | 1.2.0 | MIT | https://www.npmjs.com/package/pend |
| picocolors | 1.1.1 | ISC | https://www.npmjs.com/package/picocolors |
| pino | 10.4.0 | MIT | https://www.npmjs.com/package/pino |
| pino-abstract-transport | 3.0.0 | MIT | https://www.npmjs.com/package/pino-abstract-transport |
| pino-std-serializers | 7.1.0 | MIT | https://www.npmjs.com/package/pino-std-serializers |
| playwright | 1.65.1 | Apache-2.0 | https://www.npmjs.com/package/playwright |
| playwright-core | 1.65.1 | Apache-2.0 | https://www.npmjs.com/package/playwright-core |
| pngjs | 5.0.0 | MIT | https://www.npmjs.com/package/pngjs |
| postcss | 8.5.23 | MIT | https://www.npmjs.com/package/postcss |
| postgres | 3.4.9 | Unlicense | https://www.npmjs.com/package/postgres |
| process-warning | 5.1.1 | MIT | https://www.npmjs.com/package/process-warning |
| progress | 2.0.3 | MIT | https://www.npmjs.com/package/progress |
| prom-client | 15.1.3 | Apache-2.0 | https://www.npmjs.com/package/prom-client |
| proxy-agent | 6.5.0 | MIT | https://www.npmjs.com/package/proxy-agent |
| proxy-from-env | 1.1.0 | MIT | https://www.npmjs.com/package/proxy-from-env |
| proxy-from-env | 2.1.0 | MIT | https://www.npmjs.com/package/proxy-from-env |
| pump | 3.0.4 | MIT | https://www.npmjs.com/package/pump |
| puppeteer-core | 23.11.1 | Apache-2.0 | https://www.npmjs.com/package/puppeteer-core |
| qrcode | 1.5.4 | MIT | https://www.npmjs.com/package/qrcode |
| quick-format-unescaped | 4.0.4 | MIT | https://www.npmjs.com/package/quick-format-unescaped |
| react | 19.3.1 | MIT | https://www.npmjs.com/package/react |
| react-dom | 19.3.1 | MIT | https://www.npmjs.com/package/react-dom |
| react-is | 18.3.1 | MIT | https://www.npmjs.com/package/react-is |
| react-redux | 9.3.1 | MIT | https://www.npmjs.com/package/react-redux |
| real-require | 1.0.0 | MIT | https://www.npmjs.com/package/real-require |
| recharts | 3.11.1 | MIT | https://www.npmjs.com/package/recharts |
| redis-errors | 1.2.0 | MIT | https://www.npmjs.com/package/redis-errors |
| redis-parser | 3.0.0 | MIT | https://www.npmjs.com/package/redis-parser |
| redux | 5.0.1 | MIT | https://www.npmjs.com/package/redux |
| redux-thunk | 3.1.0 | MIT | https://www.npmjs.com/package/redux-thunk |
| require-directory | 2.1.1 | MIT | https://www.npmjs.com/package/require-directory |
| require-from-string | 2.0.2 | MIT | https://www.npmjs.com/package/require-from-string |
| require-main-filename | 2.0.0 | ISC | https://www.npmjs.com/package/require-main-filename |
| reselect | 5.2.0 | MIT | https://www.npmjs.com/package/reselect |
| ret | 0.5.1 | MIT | https://www.npmjs.com/package/ret |
| reusify | 1.1.0 | MIT | https://www.npmjs.com/package/reusify |
| rfdc | 1.4.1 | MIT | https://www.npmjs.com/package/rfdc |
| safe-regex2 | 5.1.2 | MIT | https://www.npmjs.com/package/safe-regex2 |
| safe-stable-stringify | 2.5.0 | MIT | https://www.npmjs.com/package/safe-stable-stringify |
| scheduler | 0.28.0 | MIT | https://www.npmjs.com/package/scheduler |
| secure-json-parse | 4.1.1 | BSD-3-Clause | https://www.npmjs.com/package/secure-json-parse |
| selfsigned | 2.4.1 | MIT | https://www.npmjs.com/package/selfsigned |
| semver | 7.7.4 | ISC | https://www.npmjs.com/package/semver |
| semver | 7.8.6 | ISC (optional) | https://www.npmjs.com/package/semver |
| set-blocking | 2.0.0 | ISC | https://www.npmjs.com/package/set-blocking |
| set-cookie-parser | 3.2.3 | MIT | https://www.npmjs.com/package/set-cookie-parser |
| setprototypeof | 1.2.0 | ISC | https://www.npmjs.com/package/setprototypeof |
| sharp | 0.35.5 | Apache-2.0 (optional) | https://www.npmjs.com/package/sharp |
| smart-buffer | 4.2.0 | MIT | https://www.npmjs.com/package/smart-buffer |
| socks | 2.8.11 | MIT | https://www.npmjs.com/package/socks |
| socks-proxy-agent | 8.0.5 | MIT | https://www.npmjs.com/package/socks-proxy-agent |
| sonic-boom | 4.2.1 | MIT | https://www.npmjs.com/package/sonic-boom |
| source-map | 0.6.1 | BSD-3-Clause | https://www.npmjs.com/package/source-map |
| source-map-js | 1.2.4 | BSD-3-Clause | https://www.npmjs.com/package/source-map-js |
| split2 | 4.2.0 | ISC | https://www.npmjs.com/package/split2 |
| standard-as-callback | 2.1.0 | MIT | https://www.npmjs.com/package/standard-as-callback |
| statuses | 2.0.2 | MIT | https://www.npmjs.com/package/statuses |
| streamx | 2.28.1 | MIT | https://www.npmjs.com/package/streamx |
| string-width | 4.2.3 | MIT | https://www.npmjs.com/package/string-width |
| strip-ansi | 6.0.1 | MIT | https://www.npmjs.com/package/strip-ansi |
| styled-jsx | 5.1.6 | MIT | https://www.npmjs.com/package/styled-jsx |
| tar-fs | 3.1.4 | MIT | https://www.npmjs.com/package/tar-fs |
| tar-stream | 3.3.0 | MIT | https://www.npmjs.com/package/tar-stream |
| tdigest | 0.1.3 | MIT | https://www.npmjs.com/package/tdigest |
| teex | 1.0.1 | MIT | https://www.npmjs.com/package/teex |
| text-decoder | 1.2.7 | Apache-2.0 | https://www.npmjs.com/package/text-decoder |
| thread-stream | 4.2.1 | MIT | https://www.npmjs.com/package/thread-stream |
| through | 2.3.8 | MIT | https://www.npmjs.com/package/through |
| tiny-invariant | 1.3.3 | MIT | https://www.npmjs.com/package/tiny-invariant |
| tiny-lru | 11.3.4 | BSD-3-Clause | https://www.npmjs.com/package/tiny-lru |
| toad-cache | 3.7.4 | MIT | https://www.npmjs.com/package/toad-cache |
| toidentifier | 1.0.1 | MIT | https://www.npmjs.com/package/toidentifier |
| tslib | 2.9.1 | 0BSD | https://www.npmjs.com/package/tslib |
| tweetnacl | 1.0.3 | Unlicense | https://www.npmjs.com/package/tweetnacl |
| type-is | 2.1.0 | MIT | https://www.npmjs.com/package/type-is |
| typed-query-selector | 2.12.4 | MIT | https://www.npmjs.com/package/typed-query-selector |
| unbzip2-stream | 1.4.3 | MIT | https://www.npmjs.com/package/unbzip2-stream |
| undici-types | 6.21.0 | MIT | https://www.npmjs.com/package/undici-types |
| use-sync-external-store | 1.7.0 | MIT | https://www.npmjs.com/package/use-sync-external-store |
| vary | 1.1.2 | MIT | https://www.npmjs.com/package/vary |
| victory-vendor | 37.4.1 | MIT AND ISC AND BSD-3-Clause | https://www.npmjs.com/package/victory-vendor |
| which-module | 2.0.1 | ISC | https://www.npmjs.com/package/which-module |
| wrap-ansi | 6.2.0 | MIT | https://www.npmjs.com/package/wrap-ansi |
| wrap-ansi | 7.0.0 | MIT | https://www.npmjs.com/package/wrap-ansi |
| wrappy | 1.0.2 | ISC | https://www.npmjs.com/package/wrappy |
| ws | 8.23.0 | MIT | https://www.npmjs.com/package/ws |
| y18n | 4.0.3 | ISC | https://www.npmjs.com/package/y18n |
| y18n | 5.0.8 | ISC | https://www.npmjs.com/package/y18n |
| yargs | 15.4.1 | MIT | https://www.npmjs.com/package/yargs |
| yargs | 17.7.3 | MIT | https://www.npmjs.com/package/yargs |
| yargs | 17.7.3 | MIT | https://www.npmjs.com/package/yargs |
| yargs-parser | 18.1.3 | ISC | https://www.npmjs.com/package/yargs-parser |
| yargs-parser | 21.1.1 | ISC | https://www.npmjs.com/package/yargs-parser |
| yauzl | 2.10.0 | MIT | https://www.npmjs.com/package/yauzl |
| zod | 3.23.8 | MIT | https://www.npmjs.com/package/zod |
| zod | 3.25.76 | MIT | https://www.npmjs.com/package/zod |
