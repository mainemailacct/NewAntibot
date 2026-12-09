# h2fp

HTTP/2 client fingerprints (T-007).

- `Akamai(frames, pseudoOrder)` - Akamai HTTP/2 fingerprint `SETTINGS|WINDOW_UPDATE|PRIORITY|PSEUDO_ORDER`
  (e.g. `1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p` for Chromium).
- `HeaderOrder(headers)` / `Hash(s)` - our own header-order fingerprint (lowercase names in wire order,
  pseudo-headers and `x-ab-test-*` excluded) and a 12-hex-char hash. JA4H is deliberately not implemented (FoxIO license).
- `ProfileDB` - per browser family expected Akamai fingerprints and relative header order
  (`profiles.json`, embedded; `LoadProfileDB(AB_DATA_DIR)` overrides with `<dir>/h2fp_profiles.json`).
  Header-order matching is subsequence based (`Profile.CheckOrder`): unknown and absent headers are ignored,
  fewer than 4 known headers is inconclusive. `MatchAkamai` returns Exact / Layout (only values differ) / Pseudo / None.
- `h2fptest` - loads the captured fixtures for tests. `cmd/h2capture` - the test-only capture tool.

## Tests
`go test -race ./decision/fingerprint/h2fp/...`

## Re-capturing fixtures
`go run ./decision/fingerprint/h2fp/cmd/h2capture -out decision/fingerprint/h2fp/testdata/captures -portfile <file>`
then request `https://127.0.0.1:<port>/<label>` with the client under test (self-signed cert; label = fixture name).
Keep client tooling (Playwright, venvs) outside the repo and close any browser you launch.
