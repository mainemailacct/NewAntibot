// T-063c run 5: captcha flow sanity on the live stack (headless Chromium, Cloudflare Turnstile PUBLISHED always-pass test keys).
// Checks routing and events only: the test keys pass every visitor, so this says nothing about detection.
//   node docs/reports/m5/matrix/captcha-sanity.mjs <outFile.json>      (reads AB_SEED_PASSWORD from .env, never prints it)
import { chromium } from "playwright";
import { readFileSync, writeFileSync } from "node:fs";
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
const API = "http://localhost:4000/v1", EDGE = "https://localhost:8443";
const H = { "content-type": "application/json", origin: "http://localhost:3000" };
const pw = readFileSync(".env", "utf8").match(/^AB_SEED_PASSWORD=(.*)$/m)[1].trim();
const login = await fetch(API + "/auth/login", { method: "POST", headers: H, body: JSON.stringify({ email: "demo@antibot.local", password: pw }) });
const cookie = login.headers.getSetCookie().map((c) => c.split(";")[0]).join("; ");
const api = async (m, p, b) => { const r = await fetch(API + p, { method: m, headers: { ...H, cookie }, body: b ? JSON.stringify(b) : undefined }); const t = await r.text(); if (!r.ok) throw new Error(`${m} ${p} ${r.status} ${t.slice(0, 200)}`); return t ? JSON.parse(t) : null; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const rnd = Math.random().toString(36).slice(2, 6);
const CASES = [
  { id: "captcha-link", protection: { mode: "strict", challengeType: "captcha", botAction: "decoy" }, want: "dest" },
  { id: "escalation-pow", protection: { mode: "balanced", challengeType: "pow", botAction: "decoy" }, want: "dest" },
];
const results = [], linkIds = [];
const browser = await chromium.launch({ headless: true, channel: "chromium", args: ["--disable-blink-features=AutomationControlled"] });
try {
  await api("PATCH", "/org", { captcha: { provider: "turnstile", siteKey: "1x00000000000000000000AA", secret: "1x0000000000000000000000000000000AA", useForInteractive: true } });
  await sleep(16000); // edge caches the org setting for 15 s
  for (const c of CASES) for (let i = 0; i < 3; i++) {
    const slug = `cap${c.id.replace(/\W/g, "").slice(0, 8)}${rnd}${i}`;
    const link = await api("POST", "/links", { slug, destinationUrl: "https://dest.e2e.test/landing", protection: { ...c.protection, decoyUrl: "https://decoy.e2e.test/" } });
    linkIds.push(link.id);
    await sleep(2500);
    const ctx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 800 }, locale: "en-US", userAgent: `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${browser.version()} Safari/537.36` });
    await ctx.route(/https:\/\/(dest|decoy)\.e2e\.test\//, (route) => route.fulfill({ status: 200, contentType: "text/html", body: `<h1>${route.request().url().includes("dest.") ? "DESTINATION" : "DECOY"}</h1>` }));
    const page = await ctx.newPage();
    const r = { id: c.id, i, expected: c.want, sawCaptchaPage: false, widgetFrame: false, sawPuzzle: false };
    page.on("framenavigated", (f) => { if (f === page.mainFrame()) { if (f.url().includes("/__ab/c/k")) r.sawCaptchaPage = true; } });
    const ip = `73.158.${10 + i}.${40 + CASES.indexOf(c)}`;
    await page.goto(`${EDGE}/__ab/dev/as-ip?ip=${ip}&next=/${slug}`, { waitUntil: "domcontentloaded" }).catch((e) => { r.gotoError = String(e).slice(0, 120); });
    for (let t = 0; t < 180 && !/e2e\.test/.test(page.url()); t++) {
      if (page.frames().some((f) => f.url().includes("challenges.cloudflare.com"))) r.widgetFrame = true;
      if (await page.locator("[data-ab-handle], #ab-handle, input[type=range], [role=slider]").count().catch(() => 0)) r.sawPuzzle = true;
      await page.waitForTimeout(250);
    }
    r.finalUrl = page.url();
    r.outcome = r.finalUrl.includes("dest.e2e.test") ? "dest" : r.finalUrl.includes("decoy.e2e.test") ? "decoy" : "other";
    await sleep(1500);
    const dec = await (await fetch(`${EDGE}/__ab/dev/decisions?slug=${slug}`)).json().catch(() => []);
    r.events = (dec ?? []).reverse().map((e) => ({ phase: e.phase, action: e.action, outcome: e.outcome, interactiveReason: e.interactiveReason ?? e.interactive_reason, captchaProvider: e.captchaProvider, captchaStatus: e.captchaStatus, risk: Math.round(e.risk) }));
    r.pass = r.outcome === c.want && r.widgetFrame && !r.sawPuzzle;
    results.push(r); console.log(JSON.stringify(r));
    await ctx.close();
  }
} finally {
  await browser.close();
  for (const id of linkIds) await api("DELETE", `/links/${id}`).catch(() => {});
  await api("PATCH", "/org", { captcha: { provider: "none" } }).then(() => console.log("org captcha setting removed"), (e) => console.log("FAILED to remove org captcha setting", String(e)));
  writeFileSync(process.argv[2] ?? "captcha-sanity.json", JSON.stringify({ date: new Date().toISOString(), note: "Turnstile published always-pass test keys: routing/events only", results }, null, 2));
}
console.log(results.every((r) => r.pass) ? "ALL PASS" : "SOME FAILED");
