# l3browser (sensor phase, layer 3)

Reads `rc.Sensor.L3` and `sensor_status`. Runs only in `PhaseSensor`. `New()` takes no arguments.
Weights are log-odds at score 1 / confidence 1; a layer is capped at +4.0, so L3 alone can never reach
the balanced Bot threshold (needs +4.39) without a veto. Combined L3 points of every legitimate-browser
fixture stay below the balanced Challenge threshold (+2.8).

| Signal | Weight | Veto | Rule | False-positive reasoning |
|---|---|---|---|---|
| `l3.auto.webdriver` | 4.0 | Bot | `navigator.webdriver === true` | Only WebDriver-controlled browsers set it. |
| `l3.auto.globals` | 3.5 | Bot for framework names | Names in `autoGlobals`; framework-specific (`cdc_`, `__playwright*`, `__pw*`, `callPhantom`, `_phantom`, `domAutomation*`, `__selenium*`, `__webdriver*`, `__nightmare`, `puppeteer`, `cypress`, `__nightwatch`, `__protractor`, ...) -> score 1, veto; anything else scores 0.6 x 0.9 without veto | Page-defined globals can collide with unknown names, so only known framework prefixes veto. |
| `l3.auto.cdp` | 2.0 (conf 0.7) | no | Console-serialisation probe fired | Opening DevTools triggers it. Firefox's clamped timer made the cost ratio fire on 1 of 20 real default Firefox runs (T-064b), so a Firefox UA whose TLS stack phase 1 matched to Firefox (`l1.tls.browser_match` in Prior) is exempt; a Firefox UA alone is not (a Chromium bot could claim it to drop the only §18.3 escalation evidence). |
| `l3.tamper.native` | 1.2 (conf 0.8) | no | score = min(1, n/3) for n non-native APIs | Canvas/privacy extensions patch natives; one hit = 0.3 pts. |
| `l3.headless.artifacts` | 2.5 (conf 0.9) | no | Sum (max 1) of: no `window.chrome` 0.45, no plugins+mimeTypes 0.3 (desktop only), `Notification.permission=denied` with `permissions.query=prompt` 0.5, outer size 0x0 0.45 (not mobile). **Only for full Chromium-family browsers** (Chrome/Edge/Opera, not iOS, not WebView/in-app) | Safari, iOS, Firefox have no `window.chrome`; mobile has zero plugins; WebViews lack `chrome`/outer metrics; PDF-viewer-off users have 0 plugins (0.3 only). A user-blocked notification yields "denied" from both APIs. |
| `l3.iframe.inconsistent` | 1.8 (conf 0.85) | no | `iframe.match=false`: score 0.4 + 0.2 per differing property (max 1) | Firefox RFP / Brave farbling can differ in one property (0.6 -> 0.9 pts). Playwright WebKit mismatches `screen`. |
| `l3.wasm.anomaly` | 1.0 | no | `fpDrift` true: score 1 (conf 0.8); `ok=false`: 0.5 (conf 0.7) | Lockdown Mode / hardened browsers disable WASM. Slow `t` is ignored. |
| `l3.sensor.no_js` | 2.0 | no | `sensor_status=nojs` | Privacy users and NoScript legitimately disable JS; no-JS still scored with phase-1 signals. |
| `l3.sensor.no_webcrypto` | 0.8 | no | `sensor_status=no_webcrypto` | Old browsers / insecure contexts. |
| `l3.sensor.invalid` | 4.0 | Bot | `sensor_status=invalid` | Forged/replayed ticket, undecryptable or schema-invalid payload. Not user-reachable. |
| `l3.sensor.incomplete` | 2.0 | no | `sensor_status=error`: score 1 (conf 0.75). Status ok: fires only when >= 4 of 6 L3 probes (webdriver, cdp, headless, iframe, wasm, webcrypto) are missing; missing = absent from payload or listed in `err` as `<probe>:skipped\|timeout\|error`; score 0.5 / 0.75 / 1 for 4 / 5 / 6 missing | A few skipped probes on a slow device (<= 3 of 6) never fire it. Missing data is otherwise neutral. |

`nojs`, `error` and `invalid` short-circuit: no probe signals are produced (no payload).

Browser detection uses `rc.Enrich.Device`; if `Browser` is empty it falls back to sniffing the User-Agent
(or `sensor.l5.ua`).

## Tests
`go test -race -cover ./decision/signals/l3browser`. Fixtures: `testdata/humans.json` (17 legitimate
browser payloads: Chrome, Edge, Firefox incl. RFP, Safari incl. lockdown, iOS Safari/Chrome, Android Chrome,
Samsung, Facebook/Instagram WebViews, Brave, DevTools open, PDF viewer off, privacy extension),
`testdata/automation.json` (webdriver, Playwright/Selenium/Phantom globals, CDP, headless artefacts, iframe
spoof, WASM drift, stealth patching) and the real Playwright captures in `sensor/test/fixtures/`.
