# tlsfp - TLS ClientHello parser, JA3, JA4, stack classifier

- `Parse(raw)` parses a handshake message starting at type 0x01 (no panics; fuzzed; allocations bounded by input length).
- `JA3(ch)` (Salesforce spec, GREASE removed) and `JA4(ch, 't'|'q')` (FoxIO JA4 TLS-client, BSD-3). Also `JA4Raw/JA4Original/JA4RawOriginal`.
  **JA4H/JA4T/JA4S/JA4+ are intentionally not implemented** (FoxIO License).
- `ProfileDB.Classify(ch)` returns a `Family`: `chromium`, `firefox`, `safari_webkit` (Apple TLS stack, every iOS browser), `automation:<lib>` (go, python, curl-openssl, curl-schannel, node, java, wget, okhttp) or `unknown`, with a confidence.

## How classification works
`profiles.json` (embedded; overridable by `$AB_DATA_DIR/tls_profiles.json` via `LoadProfileDB`) holds profiles with a structural `match` (GREASE, TLS 1.3, ALPS, ECH, record_size_limit, delegated credentials, post-quantum groups, cipher prefix/has/absent/count, groups prefix, extension presence, certificate-compression algorithms) and optional exact `ja4` lists (confidence 0.98). Browser JA4s change every release and Chrome shuffles extensions, so structure carries the weight; exact JA4s only cover stable library stacks and a few known browser values. Highest confidence wins, ties go to the profile with more constraints. Nothing matching = `unknown` (never `automation`).

## Updating profiles
1. Capture the new client with `go run ./internal/capturetool/main.go -out <dir>` (clients request `https://localhost:<port>/<label>`), add the `.bin` to `testdata/captures/` and an entry in `manifest.json` (client, expected family).
2. Add/adjust a profile in `profiles.json`; run `go test ./decision/fingerprint/tlsfp/` (`TestClassifyStructureOnly` verifies the structure rules without the JA4 table).

## False-positive caveats
- Corporate TLS-intercepting proxies and security software present their own ClientHello (often OpenSSL/Go/Java): they may classify as `automation:*` or `unknown`. The collector therefore only treats `automation:*` + browser UA as strong; `unknown` is weak.
- Apple-native apps (URLSession/CFNetwork) share the `safari_webkit` shape; Chromium-based tools (headless Chrome, Electron, CEF) are indistinguishable from Chrome at TLS level.
- `curl-schannel` also matches other Windows SChannel clients (PowerShell, .NET on Windows). `wget` is a generic OpenSSL-default shape. `okhttp` is a reference profile that was NOT captured (confidence 0.6).
- No real Safari ClientHello with GREASE (iOS 15+) was available; the `apple-webkit-modern` profile is rule-derived. The Safari fixture is a real older Apple-stack capture from the FoxIO repo.

## Tests / benchmarks
`go test -race ./decision/fingerprint/tlsfp/...`; fuzz: `go test ./decision/fingerprint/tlsfp/ -run xxx -fuzz FuzzParse -fuzztime 60s`; bench: `-bench .` (Parse+JA4+classify about 3 us).
