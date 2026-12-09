# l2http

Layer-2 (HTTP protocol) collector: `l2http.New(profiles *h2fp.ProfileDB) signal.Collector` (nil -> embedded profiles).

Signals: `l2.ua.automation_tool` (VetoBot for unambiguous tool UAs, never for declared crawlers),
`l2.headers.order_mismatch`, `l2.secfetch.missing`, `l2.ch.inconsistent` (HeadlessChrome brand -> VetoBot),
`l2.h2.fingerprint_mismatch` (only with `rc.H2`), `l2.headers.accept_anomaly`.
Browser checks apply to GET navigations of browser-claiming, non-crawler UAs. The claimed family comes from
parsing the UA (WebKit for every iOS client; Android WebView via `; wv`), with `rc.Enrich.Device` refining in-app info.

`Fingerprints(rc)` returns `(akamaiFP, headerFPHash)` for `rc.Attrs["h2_fp"]` / `["header_fp"]`.

## Tests
`go test -race ./decision/signals/l2http/...`; benchmark: `go test -bench . ./decision/signals/l2http/` (~12 us/op).
Fixtures come from `decision/fingerprint/h2fp/testdata/captures`.
