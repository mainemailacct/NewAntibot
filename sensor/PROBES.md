# Sensor probes

Every probe the sensor runs, what it reads, why, and which detection signal consumes it (architecture
15.3 / 15.9). This is the basis for the operator's privacy disclosure.

**What is never collected or done:** no cookies, `localStorage` or `sessionStorage`; the only storage the sensor
touches is the device key in IndexedDB `ab`/`k` (see `key` below); no media-device labels or ids (counts only); no LAN/host/relay IP addresses (WebRTC reports
server-reflexive addresses only, plus the boolean `hasLocal`); no high-entropy client hints; no geolocation,
camera or microphone permission prompts; no network traffic except same-origin `GET /__ab/s/ping`,
`POST /__ab/s/collect` and the edge's own STUN server (`stun:` URL from the bootstrap block). Everything is
encrypted into one envelope (AES-256-GCM) and sent to the edge that served the page; `l4.webrtc.publicIps`
is the only raw IP and the edge uses it in memory only.

| Probe (payload field) | What it reads | Why | Signal(s) |
|---|---|---|---|
| `l3.webdriver` | `navigator.webdriver === true` | W3C automation flag set by WebDriver/Playwright/Puppeteer | `l3.auto.webdriver` |
| `l3.webcrypto` | presence of `crypto.subtle` | tells the edge whether the envelope could be encrypted | `l3.sensor.no_webcrypto` |
| `l3.autoGlobals` | own property names of `window`, `document`, `document.documentElement` matching known automation names (`cdc_*`, `__playwright*`, `__pwInitScripts`, `callPhantom`, `_phantom`, `domAutomation*`, `__nightmare`, `__selenium*`, `__webdriver*`, ...); automation attributes on `<html>` | framework fingerprints | `l3.auto.globals` |
| `l3.cdp` | relative cost of `console.debug(<Map of 300 objects>)` vs `console.debug("x")` (median of three rounds, threshold 6): a CDP client with Runtime enabled makes Chromium build remote-object previews, an unattached browser does not (T-027b replaced the old trapped-getter probe, which fired in every Chromium) | automation driven through the DevTools protocol (Playwright, Puppeteer); also true for a visitor with DevTools open (low weight) | `l3.auto.cdp` |
| `l3.nativeTamper` | `Function.prototype.toString` output, own `toString`/`prototype` on ~23 curated APIs (navigator getters, canvas, WebGL, permissions, fetch, ...) | stealth plugins that patch APIs leave non-native source | `l3.tamper.native` |
| `l3.headless.*` | `outerWidth/Height` zero, `window.chrome` presence, plugin / mimeType counts, `Notification.permission`, `permissions.query({notifications})` state, `document.hasFocus()`, `visibilityState` | classic headless-Chrome artifacts (e.g. `permNotif=denied` with `permQuery=prompt`) | `l3.headless.artifacts` |
| `l3.iframe` | navigator/screen/WebGL strings of a fresh hidden same-origin `about:blank` iframe vs the top frame | patches applied only to the top frame or screen/viewport emulation | `l3.iframe.inconsistent` |
| `l3.wasm` | time to instantiate and run a 60-byte inline WebAssembly module (no fetch); float result vs JS | WASM-less/instrumented engines, FP drift | `l3.wasm.anomaly` |
| `l4.canvas` | 64-bit hash of a 2D render (text, gradients, curves; no emoji since T-027b) rendered twice; `noise` = renders differ | device entropy; randomised canvas (privacy extensions or anti-detect tools) | `l4.canvas.noise`, device hash |
| `l4.webgl` | `VENDOR`/`RENDERER` (unmasked when `WEBGL_debug_renderer_info` exists), hash of 30 capability parameters, extension count; context is released | GPU identity, software renderers (SwiftShader/llvmpipe) | `l4.gpu.software_renderer`, device hash |
| `l4.webgpu` | `adapter.info` vendor and architecture (never blocks; 100 ms cap) | GPU cross-check | `l4.hw.implausible` |
| `l4.audio` | hash of an `OfflineAudioContext` render (no output device is opened) | device entropy | device hash |
| `l4.fonts` | which of a fixed list of 46 font families are installed (T-031: canvas `measureText` width of a probe string in `"<font>", <generic>` against the bare generic, two generics; DOM span measurement is the fallback; same result as the M2 DOM method in Chromium, Firefox and WebKit) | OS family cross-check and device entropy | `l4.fonts.platform_mismatch`, device hash |
| `l4.hw` | `hardwareConcurrency`, `deviceMemory`, `maxTouchPoints`, `navigator.platform`, whether `getBattery` exists (battery level is never read), number of audio-in / video-in / audio-out devices from `enumerateDevices` (no labels, no ids) | plausibility of the hardware profile | `l4.hw.implausible`, device hash |
| `l4.screen` | screen/avail size, `devicePixelRatio`, colour depth, inner/outer window size | consistency with UA and viewport | `l4.hw.implausible`, device hash |
| `l4.mq` | `prefers-color-scheme`, `pointer`, `hover`, `color-gamut`, `prefers-reduced-motion` | consistency with touch/mobile claims | `l4.hw.implausible` |
| `l4.webrtc` | ICE gathering through the edge's STUN server: server-reflexive IPs, `hasLocal` (a host candidate existed). Host (LAN/mDNS) and relay candidates are discarded in the probe | VPN/proxy that only covers TCP | `l4.webrtc.ip_mismatch` |
| `l5.tz`, `l5.tzOffset` | IANA time zone, `getTimezoneOffset()` | traveller / geo consistency | `l5.tz.geo_mismatch` |
| `l5.lang`, `l5.langs` | `navigator.language(s)` | header and geo consistency | `l5.lang.*` |
| `l5.ua`, `l5.uaData` | `navigator.userAgent`; low-entropy `userAgentData` (brands, mobile, platform) | UA vs header vs platform consistency | `l5.ua.js_mismatch`, `l5.platform.impossible`, `l5.tls.sensor_mismatch` |
| `l5.rtt` | three sequential `GET /__ab/s/ping` round trips (Resource Timing request->response start, wall clock fallback) | proxy-chain latency | `l5.rtt.proxy_chain` |
| `l6` | **Behaviour aggregates only** (architecture 16.2), recorded by passive capture-phase listeners from the start of the page until the payload is built (a few hundred ms on the sensor page): counts of pointer/mouse/touch/wheel/key/scroll/devicemotion events (trusted vs script-dispatched), event type names, sequence plausibility (press/release/click order), pointer path statistics (length, straightness, speed / acceleration variation, relative jerk, turning-angle entropy, overshoots, jumps, idle time, mean `getCoalescedEvents()` length), click distance from the target centre (fraction of its half diagonal) and press duration (max 10 each), key timing variation (dwell / flight CV, number of Backspace/Delete presses) and counts, wheel delta variation, motion-sensor noise, touch contact radius/force variance, drag statistics. **Never** stored or sent: coordinates or trajectories, key values or codes, target element text, ids or names. Key identity is reduced to a 16-bit hash only to pair press and release in memory. Memory is bounded (streaming statistics, at most 160 recent points per stroke). Scripted events (`isTrusted = false`) are counted but never aggregated. Retention: the edge scores it in the same request and keeps the aggregates only as decision-event features (same retention as the other sensor fields, 90 days default); an empty object means "no input", which is neutral. | accessibility-neutral: absence of input is never suspicious; automation that dispatches synthetic or perfectly regular input | `l6.*` (T-034) |
| `key` | **Device key** (architecture 16.3): one non-extractable ECDSA P-256 key pair per browser profile and edge origin, generated on first run and kept in IndexedDB database `ab`, store `k` (the private key never leaves WebCrypto and cannot be exported). The payload carries the public JWK, `kid` = first 22 chars of the RFC 7638 thumbprint, and a signature over `"ab-key-1|" + <ticket id>`. **The `kid` is a persistent pseudonymous identifier** for the profile: it is not derived from hardware and is not shared across sites or edges, but it lets the operator recognise the same browser profile again. It is removed when the visitor clears site data and by the operator's site-data removal. Retention on the edge: `ab:kh:{kid}` history 90 days, derived HyperLogLogs 24 h. Hard budget 50 ms; without IndexedDB / WebCrypto (private modes), on timeout or on any error the field is simply absent. Disclose it in the privacy notice (the template includes it). | device continuity for browsers whose fingerprint is low-entropy (Safari/iOS), replaying or rotating fingerprints on one profile, forged proofs | `l7.key.*` (T-035) |
| `build`, `dur`, `err` | sensor build id (from its own URL), collection duration, probe error codes (`name:error`, `name:timeout`, `name:skipped`) | diagnostics, `l3.sensor.incomplete` | `l3.sensor.incomplete` |

## Landing beacon (`beacon.<buildId>.js`, architecture 16.6)
Optional script the operator adds to **their own landing pages** (opt-in per link: `tracking.beacon`). It runs only when the URL carries the
link's click id (`?ab_cid=...`, or the parameter named by the tag's `data-param`); otherwise it does nothing at all (no listeners, no timers).
| What | Why | Signal(s) | Retention |
|---|---|---|---|
| The same `l6` aggregates as above, recorded for at most 30 s or until the page is hidden / unloaded, plus `nav {views: 1, dwellMs, visible}` (time on page and whether it was visible). Sent **once** with `navigator.sendBeacon` (`text/plain`, no cookies set or read by the script, nothing stored, no IndexedDB) to `<script origin>/__ab/b/collect` with the click id. | post-hoc click quality: do the visitors who passed the redirect behave like people on the landing page; labels for the model | `l6.*` in the beacon phase (never changes a redirect), `clickQuality` analytics | as decision events (90 days default) |

CSP the operator must allow on the landing page: `script-src <edge origin>` (add `'nonce-...'` or the tag's `integrity` hash handling as usual; the tag should carry `integrity="sha384-..." crossorigin="anonymous"` from the manifest) and `connect-src <edge origin>` (sendBeacon is governed by `connect-src`). No other directive is involved: no inline script, no style, no image, no worker. The script defines no global.

Missing data is neutral by contract: a probe that fails, times out or is skipped is simply absent from the
payload and listed in `err`.

## External CAPTCHA page (T-061, architecture 18.2)
For organisations that opt in, the challenge page `/__ab/c/k` embeds the provider widget (Turnstile, hCaptcha or reCAPTCHA), which runs in the provider's own iframe and collects its own browser data, sends the visitor's IP and sets its own cookies; the sensor's probes do not run there and nothing from the sensor payload is shared with the provider. The page's CSP allows only the chosen provider's origins. Our server verifies the token with the provider's siteverify endpoint without the visitor's IP. See `docs/privacy/`.
