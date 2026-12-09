// Headless Chromium smoke test: the PoW page renders and runs its (external, nonce-free) challenge
// script and worker under the exact challenge CSP. Usage: node csp_smoke.mjs <playwright-core dir> <url>
import { pathToFileURL } from "node:url";
import path from "node:path";

const [pwDir, url] = process.argv.slice(2);
const { chromium } = await import(pathToFileURL(path.join(pwDir, "index.mjs")).href);
const browser = await chromium.launch({ headless: true }); // never a visible window
const problems = [];
try {
  const page = await browser.newPage();
  page.on("console", (m) => {
    if (/content security policy|refused to/i.test(m.text())) problems.push(m.text());
  });
  page.on("pageerror", (e) => problems.push(String(e)));
  const resp = await page.goto(url, { waitUntil: "load" });
  const csp = resp.headers()["content-security-policy"] ?? "";
  await page.waitForFunction(() => /ready/.test(document.getElementById("ab-status")?.textContent ?? "") && /worker-ok/.test(document.title), null, { timeout: 15000 });
  // Inline script injection must be blocked by the CSP.
  const injected = await page.evaluate(() => {
    const s = document.createElement("script");
    s.textContent = "window.__injected = 1";
    document.body.appendChild(s);
    return window.__injected === 1;
  });
  console.log(JSON.stringify({ ok: true, csp, injected, status: await page.textContent("#ab-status"), title: await page.title(), problems }));
} finally {
  await browser.close();
}
