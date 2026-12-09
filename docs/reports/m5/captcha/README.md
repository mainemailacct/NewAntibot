# T-061 external CAPTCHA E2E evidence

Run: `node scripts/e2e-captcha.mjs docs/reports/m5/captcha` against an isolated stack (compose project `abm5`, host ports +40000),
headless Chromium (`channel: "chromium"`, new headless; the legacy headless shell announces `HeadlessChrome` and is correctly judged a bot),
real provider endpoints, each provider's published test keys. Raw results: `e2e-result.json`; screenshots `<case>-page.png` (widget) and `<case>-final.png`.

| Provider | Case | Widget rendered | Real siteverify | Outcome |
|---|---|---|---|---|
| Turnstile | pass (test secret `1x00..AA`) | yes | solved | destination |
| Turnstile | fail (test secret `2x00..AA`) | yes | failed | decoy |
| hCaptcha | pass (test key, dummy secret) | yes (one checkbox click) | solved | destination |
| hCaptcha | fail (wrong non-dummy secret) | yes | failed | decoy |
| reCAPTCHA v2 | pass (test keys) | yes (one checkbox click) | solved | destination |
| reCAPTCHA v2 | fail (secret altered) | yes | failed | decoy |

Notes: the browser reaches the captcha page through the escalation floor (`l3.auto.cdp` at the sensor phase). The "fail" cases use the
providers' always-pass site key with a rejected secret, because the always-block widgets never yield a token to submit. Test-key
hostnames (`example.com`, `dummy-key-pass`, `testkey.google.com`) are tolerated only with `AB_ENV=dev`. No provider refused headless.
