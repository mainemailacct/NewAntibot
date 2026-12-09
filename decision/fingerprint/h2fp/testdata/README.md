# h2fp test data

`captures/*.json` are real-client captures made with `cmd/h2capture` (TLS + ALPN h2 on an ephemeral
localhost port; raw frames read with `x/net/http2` Framer, headers decoded with `hpack`).
Captured 2026-11-24 on Windows 11. Client UA is stored in each file (`client`).

| Fixture | Client |
|---|---|
| playwright-chromium-headed | Playwright Chromium 159 (headed) |
| playwright-chromium-headless | Playwright Chromium headless shell (UA `HeadlessChrome/159`) |
| playwright-firefox | Playwright Firefox 159 (headless) |
| edge-host | Host Microsoft Edge 157, normal launch with a temporary `--user-data-dir` (closed afterwards); matches the transport worker's independent observation |
| curl-http2 | curl 8.x `--http2` (official `curlimages/curl` Docker image; host curl lacks HTTP/2) |
| node-fetch | Node 26 global `fetch` (undici) |
| python-httpx | Python 3.12, `httpx[http2]` 0.28.1 |
| go-x-net-http2 | Go `golang.org/x/net/http2` Transport |

## Safari (not capturable on Windows) - documented values
Profile `safari-macos`/`safari-ios` in `profiles.json` are **not captured**:
- Pseudo-header order `m,s,p,a`: Scrapfly, "HTTP/2 and HTTP/3 fingerprinting guide" (scrapfly.io/blog/posts/http2-http3-fingerprinting-guide).
- SETTINGS (`2:0;4:...;3:100`) and WINDOW_UPDATE (10485760 / 10420225) values: recalled from public Akamai-format
  fingerprint databases and community reports; not verified against a device. The Akamai format itself is from
  Shuster/Hajaj, Black Hat EU 2017, "Passive Fingerprinting of HTTP/2 Clients".
- Safari header order has `order_confidence` 0.5 (violations score half) because it is unverified.
Replace with real captures from a Mac/iPhone when available (`AB_DATA_DIR/h2fp_profiles.json` can override).
