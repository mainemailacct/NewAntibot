import { spawn } from "node:child_process";
import { existsSync, mkdtempSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import type { BrowserContextOptions, Page as PwPage } from "playwright";
import type { CaseContext, ClientResult, ProfileAvailability } from "../types.js";
import { exec } from "./exec.js";
import { CHROME_UA } from "./headers.js";
import { findBrowser, killTree, removeDirRetry, startUrl } from "./human.js";
import { fromJsonLine, venvPython } from "./tools.js";
import { TEST_IP_HEADER } from "./headers.js";

const SCRIPTS = fileURLToPath(new URL("../scripts/", import.meta.url));
const ok = (): ProfileAvailability => ({ ok: true });
const no = (reason: string): ProfileAvailability => ({ ok: false, reason });

// ---------------- Playwright bots (own browser per case, closed afterwards) ----------------

export type PwEngine = "chromium" | "firefox" | "webkit";

export interface PwBotOptions {
  engine: PwEngine;
  headed: boolean;
  /** Hide the obvious automation switches (no --enable-automation, AutomationControlled off): an "evasion" client. */
  quiet?: boolean;
  context?: BrowserContextOptions;
  /** Script injected before any page script (anti-detect imitation). */
  initScript?: string;
  /** Request headers forced on the wire (e.g. a mismatching Accept-Language). */
  headers?: Record<string, string>;
}

export async function probePwEngine(engine: PwEngine): Promise<ProfileAvailability> {
  try {
    const p = await import("playwright");
    const exe = p[engine].executablePath();
    return existsSync(exe) ? ok() : no(`playwright ${engine} not installed (npm run setup)`);
  } catch {
    return no("playwright not installed");
  }
}

function watchSlugResponse(page: PwPage, slug: string): { get: () => ClientResult | undefined; at: () => number | undefined } {
  let first: ClientResult | undefined;
  let at: number | undefined;
  page.on("response", (r) => {
    if (first || !r.request().isNavigationRequest() || !new URL(r.url()).pathname.endsWith(`/${slug}`)) return;
    at = Date.now();
    first = { status: r.status() };
    const h = r.headers();
    if (h["location"]) first.location = h["location"];
    if (h["x-ab-debug"]) first.debug = h["x-ab-debug"];
    r.text().then((t) => {
      if (first && t) first.bodyHead = t.slice(0, 2048);
    }, () => undefined);
  });
  return { get: () => first, at: () => at };
}

/** Navigate (through the as-ip hook when the profile has a test IP) with a Playwright browser. */
export async function runPlaywrightBot(ctx: CaseContext, o: PwBotOptions): Promise<ClientResult> {
  const pwm = await import("playwright");
  const started = Date.now();
  const launchOpts = {
    headless: !o.headed,
    args: o.engine === "chromium" ? [...(o.headed ? ["--window-position=40,40", "--window-size=1100,720"] : []), ...(o.quiet ? ["--disable-blink-features=AutomationControlled"] : [])] : [],
    ...(o.quiet && o.engine === "chromium" ? { ignoreDefaultArgs: ["--enable-automation"] } : {}),
    ...(o.engine === "chromium" && !o.headed ? { channel: "chromium" as const } : {}),
  };
  const browser = await pwm[o.engine].launch(launchOpts);
  try {
    const context = await browser.newContext({ ignoreHTTPSErrors: true, ...(o.context ?? {}) });
    if (o.initScript) await context.addInitScript(o.initScript);
    if (o.headers) {
      // CDP locale emulation also rewrites Accept-Language, so override the headers on the wire instead
      const extra = o.headers;
      await context.route("**/*", (route) => route.continue({ headers: { ...route.request().headers(), ...Object.fromEntries(Object.entries(extra).map(([k, v]) => [k.toLowerCase(), v])) } }));
    }
    const page = await context.newPage();
    const watch = watchSlugResponse(page, ctx.slug);
    let error: string | undefined;
    try {
      await page.goto(startUrl(ctx), { waitUntil: "domcontentloaded", timeout: ctx.timeoutMs });
    } catch (e) {
      error = String((e as Error).message).split("\n")[0]?.slice(0, 200);
    }
    await ctx.waitForHit(Math.min(ctx.timeoutMs, 7000));
    await new Promise((r) => setTimeout(r, 100));
    const f = watch.get();
    const res: ClientResult = { ...f, finalUrl: page.url(), sensorPageAt: watch.at(), durationMs: Date.now() - started };
    if (error && !f) res.error = error;
    return res;
  } finally {
    await browser.close().catch(() => undefined);
  }
}

/** Init script imitating anti-detect browsers: canvas/audio noise and patched navigator properties. */
export const ANTIDETECT_INIT_SCRIPT = `(() => {
  const noise = () => (Math.random() * 2 - 1);
  const origGet = CanvasRenderingContext2D.prototype.getImageData;
  CanvasRenderingContext2D.prototype.getImageData = function (...a) {
    const d = origGet.apply(this, a);
    for (let i = 0; i < d.data.length; i += 997) d.data[i] = (d.data[i] + (noise() > 0 ? 1 : -1)) & 255;
    return d;
  };
  const origUrl = HTMLCanvasElement.prototype.toDataURL;
  HTMLCanvasElement.prototype.toDataURL = function (...a) {
    try { const c = this.getContext('2d'); if (c && this.width && this.height) { const px = c.getImageData(0, 0, 1, 1); c.putImageData(px, 0, 0); } } catch (e) {}
    return origUrl.apply(this, a);
  };
  if (window.AudioBuffer) {
    const og = AudioBuffer.prototype.getChannelData;
    AudioBuffer.prototype.getChannelData = function (...a) { const d = og.apply(this, a); for (let i = 0; i < d.length; i += 100) d[i] += noise() * 1e-7; return d; };
  }
  const def = (o, k, v) => { try { Object.defineProperty(o, k, { get: () => v, configurable: true }); } catch (e) {} };
  def(navigator, 'webdriver', false);
  def(navigator, 'hardwareConcurrency', 12);
  def(navigator, 'deviceMemory', 16);
  def(navigator, 'languages', ['en-US', 'en']);
  def(navigator, 'plugins', [1, 2, 3, 4, 5]);
})();`;

export const IPHONE_UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1";

export { CHROME_UA };

// ---------------- external automation scripts (Selenium, UC, stealth), killed after the outcome ----------------

/** Spawn a child process and wait for an outcome hit, its exit, or the timeout; then kill its tree + temp profile. */
async function runUntilHit(ctx: CaseContext, cmd: string, args: string[], profileDir: string, maxMs: number): Promise<ClientResult> {
  const started = Date.now();
  const child = spawn(cmd, args, { stdio: ["ignore", "pipe", "pipe"], windowsHide: false });
  let stdout = "";
  let stderr = "";
  child.stdout.on("data", (d: Buffer) => {
    if (stdout.length < 1 << 16) stdout += d.toString("utf8");
  });
  child.stderr.on("data", (d: Buffer) => {
    if (stderr.length < 1 << 16) stderr += d.toString("utf8");
  });
  const exited = new Promise<"exit">((r) => child.on("close", () => r("exit")));
  try {
    const hit = ctx.waitForHit(maxMs);
    const which = await Promise.race([hit.then(() => "hit" as const), exited]);
    if (which === "hit") await new Promise((r) => setTimeout(r, 500));
    // The script keeps the browser open; if it exited without a hit, wait for a late hit briefly.
    else await ctx.waitForHit(1500);
    const line = stdout.trim().split(/\r?\n/).pop();
    const res: ClientResult = { durationMs: Date.now() - started };
    if (line && which === "exit") {
      const j = fromJsonLine(line, stderr, 0, false);
      if (j.error) res.error = j.error;
    }
    return res;
  } finally {
    await killTree(child.pid, profileDir);
    await removeDirRetry(profileDir);
  }
}

function chromeBinary(): string | undefined {
  return findBrowser("chrome") ?? findBrowser("edge");
}

export async function probeSelenium(root: string, uc: boolean): Promise<ProfileAvailability> {
  const py = venvPython(root);
  if (!existsSync(py)) return no("python venv missing (npm run setup)");
  if (!chromeBinary()) return no("Chrome/Edge not installed");
  const r = await exec(py, ["-c", uc ? "import undetected_chromedriver" : "import selenium"], { timeoutMs: 30000 });
  if (r.code === 0) return ok();
  return no(uc ? "undetected-chromedriver not installed (optional, GPL-3.0; `npm run setup -w testing/harness -- --with-uc`)" : "python module selenium missing (npm run setup)");
}

export async function runSelenium(ctx: CaseContext, kind: "selenium" | "uc", headless: boolean): Promise<ClientResult> {
  const bin = chromeBinary();
  if (!bin) return { error: "no Chrome/Edge" };
  const dir = mkdtempSync(join(tmpdir(), "ab-harness-sel-"));
  return runUntilHit(ctx, venvPython(ctx.root), ["-I", join(SCRIPTS, "selenium_client.py"), kind, headless ? "1" : "0", bin, dir, startUrl(ctx), "30"], dir, Math.max(ctx.timeoutMs, 25000));
}

const rootRequire = (root: string): NodeRequire => createRequire(join(root, "package.json"));

export function probeStealth(root: string, lib: "puppeteer" | "playwright"): ProfileAvailability {
  try {
    const r = rootRequire(root);
    r.resolve("puppeteer-extra-plugin-stealth");
    r.resolve(lib === "puppeteer" ? "puppeteer-extra" : "playwright-extra");
  } catch {
    return no(`${lib === "puppeteer" ? "puppeteer-extra" : "playwright-extra"} + stealth plugin not installed (npm install)`);
  }
  if (lib === "puppeteer" && !chromeBinary()) return no("Chrome/Edge not installed");
  return ok();
}

export async function runStealth(ctx: CaseContext, lib: "puppeteer" | "playwright", headless: boolean): Promise<ClientResult> {
  const dir = mkdtempSync(join(tmpdir(), "ab-harness-stealth-"));
  return runUntilHit(ctx, process.execPath, [join(SCRIPTS, "stealth-client.mjs"), lib, headless ? "1" : "0", chromeBinary() ?? "-", dir, startUrl(ctx), "30"], dir, Math.max(ctx.timeoutMs, 25000));
}

// ---------------- curl_cffi (curl-impersonate) ----------------

export async function probeCurlCffi(root: string): Promise<ProfileAvailability> {
  const py = venvPython(root);
  if (!existsSync(py)) return no("python venv missing (npm run setup)");
  const r = await exec(py, ["-c", "import curl_cffi"], { timeoutMs: 30000 });
  return r.code === 0 ? ok() : no("python module curl_cffi missing (npm run setup)");
}

export async function runCurlCffi(ctx: CaseContext, headers: Record<string, string>): Promise<ClientResult> {
  const h = ctx.testIp ? { ...headers, [TEST_IP_HEADER]: ctx.testIp } : headers;
  const r = await exec(venvPython(ctx.root), ["-I", join(SCRIPTS, "curlcffi_client.py"), ctx.url, JSON.stringify(h)], { timeoutMs: 25000 });
  const res = fromJsonLine(r.stdout, r.stderr, r.code, r.timedOut);
  return { ...res, sensorPageAt: Date.now() };
}
