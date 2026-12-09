// External CAPTCHA E2E (T-061): headless Chromium against the isolated stack (compose project abm5, ports +40000)
// with each provider's PUBLISHED TEST KEYS. Usage: node scripts/e2e-captcha.mjs <outDir>
// Every case configures the org through the API, creates a `captcha` link, visits it and records what the visitor ends on.
import { chromium } from "playwright";
import { mkdirSync, writeFileSync } from "node:fs";

process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0"; // dev-CA edge on localhost, test traffic only
const API = process.env.E2E_API ?? "http://localhost:44000";
const EDGE = process.env.E2E_EDGE ?? "https://localhost:48443";
const out = process.argv[2] ?? "docs/reports/m5/captcha";
mkdirSync(out, { recursive: true });

// Published test keys (official documentation of each provider). "fail" pairs use the public always-pass site key with a
// secret the provider's siteverify rejects, because the always-fail Turnstile site key never yields a token to submit.
const CASES = [
  { id: "turnstile-pass", provider: "turnstile", siteKey: "1x00000000000000000000AA", secret: "1x0000000000000000000000000000000AA", frame: "challenges.cloudflare.com", want: "dest" },
  { id: "turnstile-fail", provider: "turnstile", siteKey: "1x00000000000000000000AA", secret: "2x0000000000000000000000000000000AA", frame: "challenges.cloudflare.com", want: "decoy" },
  { id: "hcaptcha-pass", provider: "hcaptcha", siteKey: "10000000-ffff-ffff-ffff-000000000001", secret: "0x0000000000000000000000000000000000000000", frame: "hcaptcha.com", want: "dest" },
  { id: "hcaptcha-fail", provider: "hcaptcha", siteKey: "10000000-ffff-ffff-ffff-000000000001", secret: "0x1111111111111111111111111111111111111111", frame: "hcaptcha.com", want: "decoy" },
  { id: "recaptcha_v2-pass", provider: "recaptcha_v2", siteKey: "6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI", secret: "6LeIxAcTAAAAAGG-vFI1TnRWxMZNFuojJ4WifJWe", frame: "google.com/recaptcha", want: "dest" },
  { id: "recaptcha_v2-fail", provider: "recaptcha_v2", siteKey: "6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI", secret: "6LeIxAcTAAAAAGG-vFI1TnRWxMZNFuojJ4WifJWf", frame: "google.com/recaptcha", want: "decoy" },
];

async function api(method, path, body, cookie) {
  const res = await fetch(API + "/v1" + path, {
    method, headers: { "content-type": "application/json", origin: "http://localhost:43000", ...(cookie ? { cookie } : {}) }, body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  if (!res.ok) throw new Error(`${method} ${path}: ${res.status} ${text.slice(0, 300)}`);
  return { json: text ? JSON.parse(text) : null, cookie: (res.headers.getSetCookie?.() ?? []).map((c) => c.split(";")[0]).join("; ") };
}

const rnd = Math.random().toString(36).slice(2, 8);
const reg = await api("POST", "/auth/register", { email: `e2e-${rnd}@example.com`, password: "correct-horse-battery", name: "E2E", orgName: `E2E ${rnd}` });
const cookie = reg.cookie;
const results = [];

const browser = await chromium.launch({ headless: true, channel: "chromium", args: ["--disable-blink-features=AutomationControlled"] });
for (const c of CASES) {
  const r = { id: c.id, provider: c.provider, expected: c.want };
  try {
    await api("PATCH", "/org", { captcha: { provider: c.provider, siteKey: c.siteKey, secret: c.secret } }, cookie);
    await new Promise((res) => setTimeout(res, 16_000)); // the edge caches the org setting for 15 s
    const slug = `cap-${c.id.replace(/[^a-z0-9]/gi, "").toLowerCase()}-${rnd}`;
    await api("POST", "/links", {
      slug, destinationUrl: "https://dest.e2e.test/landing", protection: { mode: "strict", challengeType: "captcha", botAction: "decoy", decoyUrl: "https://decoy.e2e.test/" },
    }, cookie);
    await new Promise((res) => setTimeout(res, 1500));
    const ctx = await browser.newContext({
      ignoreHTTPSErrors: true,
      userAgent: `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${browser.version()} Safari/537.36`,
      viewport: { width: 1280, height: 800 }, locale: "en-US",
    });
    await ctx.route(/https:\/\/(dest|decoy)\.e2e\.test\//, (route) => route.fulfill({ status: 200, contentType: "text/html", body: `<h1>${route.request().url().includes("dest.") ? "DESTINATION" : "DECOY"}</h1>` }));
    const page = await ctx.newPage();
    const csp = [];
    page.on("console", (m) => { if (/Content Security Policy|Refused to/i.test(m.text())) csp.push(m.text().slice(0, 200)); });
    page.on("response", (resp) => { if (resp.url().includes("/__ab/c/k")) r.csp = resp.headers()["content-security-policy"]?.replace(/nonce-[A-Za-z0-9_-]+/g, "nonce-N"); });
    const t0 = Date.now();
    await page.goto(`${EDGE}/${slug}`, { waitUntil: "domcontentloaded" }).catch((e) => { r.gotoError = String(e).slice(0, 200); });
    // widget: the provider's iframe appears on the /__ab/c/k page
    r.pageSeen = false;
    for (let i = 0; i < 60 && !r.pageSeen; i++) {
      if (page.url().includes("/__ab/c/k")) r.pageSeen = true;
      else if (/e2e\.test/.test(page.url())) break;
      else await page.waitForTimeout(250);
    }
    if (r.pageSeen) {
      await page.waitForTimeout(500);
      r.widgetFrame = false;
      for (let i = 0; i < 120 && !r.widgetFrame; i++) {
        r.widgetFrame = page.frames().some((f) => f.url().includes(c.frame));
        if (!r.widgetFrame) await page.waitForTimeout(250);
      }
      await page.screenshot({ path: `${out}/${c.id}-page.png` });
      // hCaptcha and reCAPTCHA v2 test keys render a checkbox that needs one click (Turnstile resolves on its own)
      const click = c.provider === "hcaptcha" ? ["iframe[src*='hcaptcha.com'][src*='checkbox']", "#checkbox"] : c.provider === "recaptcha_v2" ? ["iframe[title='reCAPTCHA']", ".recaptcha-checkbox-border"] : null;
      if (click) {
        r.clicked = await page.frameLocator(click[0]).first().locator(click[1]).click({ timeout: 15_000 }).then(() => true, (e) => String(e).slice(0, 160));
      }
    }
    await page.waitForURL(/e2e\.test/, { timeout: 45_000 }).catch(() => {});
    r.finalUrl = page.url();
    r.outcome = r.finalUrl.includes("dest.e2e.test") ? "dest" : r.finalUrl.includes("decoy.e2e.test") ? "decoy" : "other";
    r.elapsedMs = Date.now() - t0;
    r.cspConsole = csp;
    await page.screenshot({ path: `${out}/${c.id}-final.png` }).catch(() => {});
    const dec = await (await fetch(`${EDGE}/__ab/dev/decisions?slug=${slug}`).catch(() => null))?.json?.().catch(() => null);
    r.events = (dec ?? []).reverse().map((e) => ({ phase: e.phase, action: e.action, outcome: e.outcome, captchaProvider: e.captchaProvider, captchaStatus: e.captchaStatus, risk: Math.round(e.risk), signals: (e.signals ?? []).filter((s) => /captcha|auto\.cdp/.test(s.id)).map((s) => s.id) }));
    r.pass = r.outcome === c.want && r.widgetFrame === true;
    await ctx.close();
  } catch (e) {
    r.error = String(e).slice(0, 400);
    r.pass = false;
  }
  console.log(JSON.stringify(r));
  results.push(r);
}
await browser.close();
writeFileSync(`${out}/e2e-result.json`, JSON.stringify({ date: new Date().toISOString(), edge: EDGE, results }, null, 2));
console.log(results.every((r) => r.pass) ? "ALL PASS" : "SOME FAILED");
