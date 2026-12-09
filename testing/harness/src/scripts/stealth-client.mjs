// puppeteer-extra / playwright-extra with the stealth plugin (evasion baseline).
// Usage: node stealth-client.mjs <puppeteer|playwright> <headless 0|1> <chrome-binary|-> <profile-dir> <start-url> <seconds>
// Prints one JSON line {url} or {error}. The harness kills the process tree once the outcome server saw a hit.
import { createRequire } from "node:module";
const [lib, headless, binary, profile, url, seconds] = process.argv.slice(2);
const require = createRequire(import.meta.url);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const head = headless === "1";
const out = {};
let browser;
try {
  if (lib === "puppeteer") {
    const { addExtra } = require("puppeteer-extra");
    const stealth = require("puppeteer-extra-plugin-stealth");
    const pptr = addExtra(require("puppeteer-core"));
    pptr.use(stealth());
    browser = await pptr.launch({
      executablePath: binary,
      headless: head ? "new" : false,
      userDataDir: profile,
      acceptInsecureCerts: true,
      args: ["--no-first-run", "--no-default-browser-check", "--window-size=1100,720"],
    });
    const page = await browser.newPage();
    await page.goto(url, { waitUntil: "domcontentloaded", timeout: 20000 }).catch(() => undefined);
    await sleep(Number(seconds) * 1000);
    out.url = page.url();
  } else {
    const { chromium } = require("playwright-extra");
    const stealth = require("puppeteer-extra-plugin-stealth");
    chromium.use(stealth());
    browser = await chromium.launch({ headless: head, args: ["--window-position=40,40", "--window-size=1100,720"] });
    const ctx = await browser.newContext({ ignoreHTTPSErrors: true });
    const page = await ctx.newPage();
    await page.goto(url, { waitUntil: "domcontentloaded", timeout: 20000 }).catch(() => undefined);
    await sleep(Number(seconds) * 1000);
    out.url = page.url();
  }
} catch (e) {
  out.error = String(e && e.message ? e.message : e).split("\n")[0].slice(0, 300);
} finally {
  try { await browser?.close(); } catch { /* ignore */ }
}
console.log(JSON.stringify(out));
process.exit(0);
