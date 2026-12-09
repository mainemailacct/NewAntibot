# ANTIBOT dashboard

Next.js (App Router) + React + TypeScript (strict) + Tailwind CSS v4 + Recharts control-plane UI for marketers and admins.
The API is consumed through `openapi-fetch` with types generated from `contracts/openapi.yaml`.

## Pages

| Route | Purpose |
|---|---|
| `/login`, `/register` | Cookie-session auth |
| `/login`, `/accept-invite?token=` | Sign-in with optional TOTP second step (authenticator code or recovery code); accept an organisation invite |
| `/` | Overview: range picker, KPI tiles (Clicks, Human verified, Bots, Challenged, Unresolved, each with a definition tooltip), CSV/JSON export, stacked time series, bot categories, countries, device/OS/browser, live threat feed (SSE; the request and sensor phase of one request are one row, "phase 1 -> sensor result") |
| `/links` | Searchable, filterable link table, create dialog |
| `/links/[id]` | Full LinkConfig editor (protection mode, **Sensor** Auto/Always/Adaptive/Off, **Advanced: signal overrides** from the `/signals` catalogue), targeting rules, geo-fence, limits, parameter handling, QR, per-link analytics (incl. unresolved / sensor-checked, export), decision log with two-phase "Why?" (request phase, sensor phase, layers L1-L5, vetoes, device hash, manual Human/Bot label) |
| `/signals` | Hit rate per signal (`/analytics/signals`), layer and phase filters, catalogue description, action mix: the weight-tuning view |
| `/conversions` | Conversions joined to the final verdict: KPIs, rate human vs bot vs unresolved, per link, latest bot conversions (fraud signal); per-link stats also on `/links/[id]` |
| `/credential-abuse` | Login-risk summary, attempts/failures/blocked series, top flags, `POST /v1/risk/login` snippet (placeholder key) |
| `/alerts` | Rules (type, threshold, window, cooldown, channels, enable), channels (webhook URL + signing secret shown once, Telegram token + chat id), test-send result, delivery history; admin+ edit, everyone else read-only |
| `/admin/models` | Platform admins only: model versions with `meta.json` metrics, shadow metrics, activate as shadow/active (`activeOrgs`) behind a confirmation; hidden in the nav for everyone else |
| `/whitelist` | IP / CIDR whitelist (propagates to the edge within 30 s) |
| `/domains` | Custom domains, TXT instructions with copy buttons, verify |
| `/abuse` | Organisation abuse reports (owner/admin) |
| `/security` | TOTP: QR enrolment, recovery codes shown once (copy / download), disable |
| `/api-keys` | Create keys with scopes (key shown once), list, revoke (owner/admin) |
| `/members` | Members, invite (single-use link shown once), change role, remove; options follow the RBAC matrix (owner/admin) |
| `/admin/abuse` | Platform abuse triage across organisations (only when `platformRole: admin`) |

M3 additions to existing pages: the link form has challenge type (none / invisible / PoW / interactive with the `AB_INTERACTIVE_ENABLED` note; new links default as the API does), a canary toggle with a warning and a tracking section (click id, parameter name, beacon with copyable `<script>` snippet, CSP and privacy hint); the Overview shows challenge pass rate, honeypot and canary hits and click quality (hidden when null); Signals covers L1-L8 and the request / sensor / challenge / beacon phases; the decision log lists every phase with `kid`, `pow_ms` and `model_log_odds`, and "Why?" adds the challenge phase, the beacon verdict and the `ml.model` contribution (shadow: "would have added ...").

## Develop

From the repo root (`npm install` once):

```bash
npm run dev:mock -w dashboard     # mock API on :4100 + Next on :3100 (login alice@example.com / correct-horse-battery)
PORT=3200 MOCK_PORT=4200 npm run dev:mock -w dashboard   # custom ports
AB_API_URL=http://localhost:4000 npm run dev -w dashboard # against the real API (Next on :3100)
npm run gen:api -w dashboard      # regenerate src/generated/openapi.ts after contract changes
```

Mock accounts (password `correct-horse-battery`): `alice@example.com` owner, `bruno@example.com` admin, `carol@example.com` member, `erin@example.com` viewer,
`dave@example.com` owner (used by the TOTP flow), `admin@example.com` platform admin. Any TOTP code `123456` is accepted by the mock.
The mock reads `../contracts/signal-catalog.json` for `GET /signals` and generates two-phase decisions (a sensor-phase event follows the request-phase event on the SSE stream).

The mock (`mock/server.mjs`, dependency-free) implements every endpoint the dashboard uses with in-memory state, realistic
validation errors (400/409/422), generated decisions with signals and an SSE stream emitting a decision about once per second.

### API proxy

A catch-all Route Handler (`src/app/api/[...path]/route.ts`, logic in `src/lib/apiProxy.ts`) forwards `/api/*` to
`${AB_API_URL}/v1/*` so session cookies are same-origin. `AB_API_URL` is read on every request (no build-time value; default
`http://localhost:4000`). Long-lived responses would be buffered, so `/api/stream/decisions` has its own streaming Route Handler
(`src/app/api/stream/decisions/route.ts`) that pipes the upstream SSE body through unchanged.

### Security headers (T-055 F-7)

`src/proxy.ts` sets a per-request nonce Content-Security-Policy (`src/lib/csp.ts`: `script-src 'self' 'nonce-...' 'strict-dynamic'`,
`frame-ancestors 'none'`, `base-uri 'none'`, `form-action 'self'`, `object-src 'none'`); the root layout renders per request so the nonce
reaches Next's scripts and the theme script. `next.config.ts` adds HSTS, `X-Content-Type-Options`, `Referrer-Policy: same-origin`,
`X-Frame-Options: DENY` and a restrictive `Permissions-Policy` to every response. Dev mode additionally allows `'unsafe-eval'`.

## Test

```bash
npm run lint -w dashboard
npm run typecheck -w dashboard
npm test -w dashboard             # Vitest + Testing Library (targeting editor, "Why?" view, KPI formatting, validation, feed)
npm run build -w dashboard
npm run e2e -w dashboard          # Playwright flows against the mock: smoke + M2 (TOTP, API keys, invite/accept, overrides, Why? two phases + label, signals, platform admin) (starts mock + next dev on :3187/:4187)
npm run screenshots -w dashboard  # regenerates docs/screenshots/* and test/screenshots/m3/* (headless Chromium only)
```

First Playwright run needs a browser: `npx playwright install chromium`.

## Docker

Build from the repository root (npm workspaces lockfile):

```bash
docker build -f dashboard/Dockerfile --build-arg AB_API_URL=http://api:4000 -t antibot-dashboard .
```

Next standalone output, runs as a non-root user on port 3000.

## Known API gaps

- The decision event has `pow_ms` but no PoW bits / algorithm: the challenge block shows "n/a" for the difficulty (proposed: `pow_bits`, `pow_alg` on the event). `GET /models` documents `deployable`, `synthetic`, `metrics` in `api/README.md` but not in OpenAPI; the dashboard reads them as optional fields.
- `SignalStat` has no per-phase totals, so the phase-filtered hit rate on `/signals` is approximate (the denominator is derived from hits / hitRate; the UI says so). Proposed contract change: per-phase denominators in `SignalStat.byPhase`.

## External CAPTCHA and link form (T-061, M5)

`/settings` ("Organisation", owner/admin): component `CaptchaSettings` (`src/components/CaptchaSettings.tsx`). It has the provider select (`CAPTCHA_PROVIDERS`: none, Cloudflare Turnstile, hCaptcha, reCAPTCHA v2, reCAPTCHA v3), the site key, a write-only secret (an empty field keeps the stored secret while the provider is unchanged), the minimum score (reCAPTCHA v3 only, 0 to 1), the "use it as the interactive step" checkbox and `CaptchaPrivacyNotice` (what the provider receives). Save sends `PATCH /org` with `captcha`; the button stays disabled until the required fields are filled, including a new secret when the provider changes. Tests: `src/components/captcha.test.tsx`.

Link form (`src/components/LinkFormSections.tsx`): the challenge type "External CAPTCHA" is disabled, with a hint to set a provider in Organisation settings, when the organisation has none (`useCaptchaAvailable`, `src/lib/useCaptchaAvailable.ts`). The bot action "Show a 404 page" (`notfound`) carries the hint "Bots see the same response as a link that does not exist."; the interactive hint covers the `AB_INTERACTIVE_ENABLED` note as before.

## Design notes

- Semantic colour tokens live in `src/app/globals.css` (light + dark): human = teal, bot = red, challenged = amber, deceive = violet,
  each bot category has a stable colour in `src/lib/palette.ts`. Decisions use the same colours everywhere (feed, log, charts).
- Form validation (`src/lib/validation.ts`, `src/lib/linkForm.ts`) mirrors the OpenAPI rules; server errors (400/409/422) are mapped back to fields.
- Screenshots: `docs/screenshots/` (regenerate with `npm run screenshots -w dashboard`).

## Organisation settings (T-052)

`/settings` ("Organisation", owner/admin): the cross-site pooling selector (`off` | `consume` default | `contribute`) with the privacy explanation and a confirmation dialog before `contribute`. Component `PoolingSettings` (`src/components/pooling.test.tsx`), mock `PATCH /org`, headless page test and screenshots `e2e/m4.spec.ts` -> `test/screenshots/m4/` (`npx playwright test e2e/m4.spec.ts`, headless Chromium only).
