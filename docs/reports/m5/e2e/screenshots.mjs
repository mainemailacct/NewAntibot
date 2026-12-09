// T-064a step 3: dashboard screenshots (headless Chromium, window-free) into docs/reports/m5/e2e/.
//   node docs/reports/m5/e2e/screenshots.mjs        (seed password from .env, never printed)
// 1 settings-captcha.png: External CAPTCHA card (Turnstile test keys set through the API, removed afterwards)
// 2 link-form-captcha-notfound.png: create-link dialog with challenge type "External CAPTCHA" and bot action "Show a 404 page" (not submitted)
// 3 why-interactive.png: link decision log, "Why?" expanded on a row with an interactive step (a headless Chromium visitor with automation visible
//   gets the 18.3 escalation: balanced `pow` link, built-in puzzle). The temporary link is deleted afterwards.
import { chromium } from "playwright";
import { readFileSync } from "node:fs";
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
const OUT = "docs/reports/m5/e2e/";
const API = "http://localhost:4000/v1", DASH = "http://localhost:3000", EDGE = "https://localhost:8443";
const H = { "content-type": "application/json", origin: DASH };
const email = "demo@antibot.local";
const pw = readFileSync(".env", "utf8").match(/^AB_SEED_PASSWORD=(.*)$/m)[1].trim();
const login = await fetch(API + "/auth/login", { method: "POST", headers: H, body: JSON.stringify({ email, password: pw }) });
const cookie = login.headers.getSetCookie().map((c) => c.split(";")[0]).join("; ");
const api = async (m, p, b) => { const r = await fetch(API + p, { method: m, headers: { ...H, cookie }, body: b ? JSON.stringify(b) : undefined }); const t = await r.text(); if (!r.ok) throw new Error(`${m} ${p} ${r.status} ${t.slice(0, 200)}`); return t ? JSON.parse(t) : null; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const browser = await chromium.launch({ headless: true, channel: "chromium", args: ["--disable-blink-features=AutomationControlled"] });
let linkId = null;
try {
  const ctx = await browser.newContext({ viewport: { width: 1360, height: 900 }, ignoreHTTPSErrors: true });
  const page = await ctx.newPage();
  await page.goto(DASH + "/login");
  await page.locator('input[type="email"], input[name="email"]').first().fill(email);
  await page.locator('input[type="password"]').first().fill(pw);
  await page.getByRole("button", { name: /sign in|log in|login/i }).first().click();
  await page.waitForURL((u) => !u.pathname.startsWith("/login"), { timeout: 20000 });

  // 1 settings
  await api("PATCH", "/org", { captcha: { provider: "turnstile", siteKey: "1x00000000000000000000AA", secret: "1x0000000000000000000000000000000AA", useForInteractive: true } });
  await page.goto(DASH + "/settings");
  await page.getByText("External CAPTCHA").first().waitFor();
  await sleep(800);
  await page.screenshot({ path: OUT + "settings-captcha.png", fullPage: true });

  // 2 link form
  await page.goto(DASH + "/links");
  await page.getByRole("button", { name: "Create link" }).first().click();
  await sleep(600);
  const dlg = page.getByRole("dialog").first();
  await dlg.getByLabel(/destination/i).first().fill("https://example.com/landing").catch(() => {});
  await dlg.locator("select").filter({ has: page.locator('option[value="captcha"]') }).first().selectOption("captcha");
  await dlg.locator("select").filter({ has: page.locator('option[value="notfound"]') }).first().selectOption("notfound");
  await sleep(500);
  await dlg.screenshot({ path: OUT + "link-form-captcha-notfound.png" });
  await page.keyboard.press("Escape");

  // 3 Why? with an interactive step
  await api("PATCH", "/org", { captcha: { provider: "none" } });
  const slug = "shot" + Math.random().toString(36).slice(2, 7);
  const link = await api("POST", "/links", { slug, destinationUrl: "https://dest.e2e.test/landing", protection: { mode: "balanced", challengeType: "pow", botAction: "decoy", decoyUrl: "https://decoy.e2e.test/" } });
  linkId = link.id;
  await sleep(2500);
  const vctx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 800 }, locale: "en-US", userAgent: `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${browser.version()} Safari/537.36` });
  await vctx.route(/https:\/\/(dest|decoy)\.e2e\.test\//, (route) => route.fulfill({ status: 200, contentType: "text/html", body: "<h1>x</h1>" }));
  const v = await vctx.newPage();
  await v.goto(`${EDGE}/__ab/dev/as-ip?ip=73.158.${100 + Math.floor(Math.random() * 100)}.${10 + Math.floor(Math.random() * 200)}&next=/${slug}`, { waitUntil: "domcontentloaded" }).catch(() => {});
  for (let t = 0; t < 80; t++) { if (await v.locator("[data-ab-handle], #ab-handle, input[type=range], [role=slider]").count().catch(() => 0)) break; await v.waitForTimeout(250); }
  await v.waitForTimeout(1500);
  await vctx.close();
  await sleep(8000); // ingest lag
  await page.goto(`${DASH}/links/${linkId}`);
  // KNOWN BLOCKER (T-064a finding): dashboard/src/app/(app)/links/[id]/page.tsx calls useCaptchaAvailable() after the early loading/error returns
  // (hooks order violation, React error #310), so the link detail page (the only place with the decision log / "Why?") crashes on every link.
  const why = page.getByRole("button", { name: "Why?" }).first();
  if (!(await why.waitFor({ timeout: 20000 }).then(() => true, () => false))) {
    console.log("link detail page did not render the decision log (React #310 crash): no why-interactive.png");
  } else {
    const rows = await page.getByRole("button", { name: "Why?" }).count();
    for (let i = 0; i < rows; i++) {
      await page.getByRole("button", { name: "Why?" }).nth(i).click();
      await sleep(500);
      if ((await page.getByText(/interactive/i).count()) > 1) break;
      await page.getByRole("button", { name: "Why?" }).nth(i).click();
    }
    await page.screenshot({ path: OUT + "why-interactive.png", fullPage: true });
  }
} finally {
  if (linkId) await api("DELETE", `/links/${linkId}`).catch(() => {});
  await api("PATCH", "/org", { captcha: { provider: "none" } }).catch(() => {});
  await browser.close();
}
