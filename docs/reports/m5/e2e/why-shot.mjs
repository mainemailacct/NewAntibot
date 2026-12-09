// T-064b: why-interactive.png - decision log of a link whose visitor got the 18.3 interactive step (headless Chromium, window-free).
//   node docs/reports/m5/e2e/why-shot.mjs <slug>
import { chromium } from "playwright";
import { readFileSync } from "node:fs";
const API = "http://localhost:4000/v1", DASH = "http://localhost:3000", H = { "content-type": "application/json", origin: DASH };
const pw = readFileSync(".env", "utf8").match(/^AB_SEED_PASSWORD=(.*)$/m)[1].trim();
const login = await fetch(API + "/auth/login", { method: "POST", headers: H, body: JSON.stringify({ email: "demo@antibot.local", password: pw }) });
const cookie = login.headers.getSetCookie().map((c) => c.split(";")[0]).join("; ");
const api = async (m, p, b) => { const r = await fetch(API + p, { method: m, headers: { ...H, cookie }, body: b ? JSON.stringify(b) : undefined }); const t = await r.text(); if (!r.ok) throw new Error(`${m} ${p} ${r.status}`); return t ? JSON.parse(t) : null; };
const slug = "why" + Math.random().toString(36).slice(2, 7);
const link = await api("POST", "/links", { slug, destinationUrl: "https://dest.e2e.test/landing", protection: { mode: "balanced", challengeType: "pow", botAction: "decoy", decoyUrl: "https://decoy.e2e.test/" } });
await new Promise((r) => setTimeout(r, 2500));
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
const vb = await chromium.launch({ headless: true, channel: "chromium", args: ["--disable-blink-features=AutomationControlled"] });
const vctx = await vb.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 800 }, locale: "en-US", userAgent: `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${vb.version()} Safari/537.36` });
await vctx.route(/https:\/\/(dest|decoy)\.e2e\.test\//, (route) => route.fulfill({ status: 200, contentType: "text/html", body: "<h1>x</h1>" }));
const v = await vctx.newPage();
await v.goto(`https://localhost:8443/__ab/dev/as-ip?ip=73.158.${100 + Math.floor(Math.random() * 100)}.${10 + Math.floor(Math.random() * 200)}&next=/${slug}`, { waitUntil: "domcontentloaded" }).catch(() => {});
for (let t = 0; t < 80; t++) { if (await v.locator("[data-ab-handle], #ab-handle, input[type=range], [role=slider]").count().catch(() => 0)) break; await v.waitForTimeout(250); }
await v.waitForTimeout(1500);
await vb.close();
await new Promise((r) => setTimeout(r, 9000));
const browser = await chromium.launch({ headless: true });
const page = await (await browser.newContext({ viewport: { width: 1360, height: 1100 } })).newPage();
await page.goto(DASH + "/login");
await page.locator('input[type="email"], input[name="email"]').first().fill("demo@antibot.local");
await page.locator('input[type="password"]').first().fill(pw);
await page.getByRole("button", { name: /sign in|log in|login/i }).first().click();
await page.waitForURL((u) => !u.pathname.startsWith("/login"));
await page.goto(`${DASH}/links/${link.id}`);
const why = page.getByRole("button", { name: "Why?" }).first();
await why.waitFor({ timeout: 20000 });
await why.click();
await page.waitForTimeout(1000);
await page.evaluate(() => { const b = [...document.querySelectorAll("button")].find((x) => x.textContent.trim() === "Why?"); const y = b.getBoundingClientRect().top + window.scrollY - 330; window.scrollTo(0, y); });
await page.waitForTimeout(600);
await page.screenshot({ path: "docs/reports/m5/e2e/why-interactive.png" });
await browser.close();
await api("DELETE", `/links/${link.id}`).catch(() => {});
