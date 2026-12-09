import { existsSync } from "node:fs";
import { join } from "node:path";
import type { Browser as PwBrowser, Page as PwPage } from "playwright";
import type { CaseContext, ClientResult, ProfileAvailability } from "../types.js";
import { CHROME_UA, CHROME_VERSION, TEST_IP_HEADER } from "./headers.js";

const ok = (): ProfileAvailability => ({ ok: true });
const no = (reason: string): ProfileAvailability => ({ ok: false, reason });

/** Browsers/processes we started; closed by closeAllBrowsers(). */
const disposers = new Set<() => Promise<void>>();
export async function closeAllBrowsers(): Promise<void> {
  for (const d of [...disposers]) await d().catch(() => undefined);
  disposers.clear();
}

/** Register a cleanup run by closeAllBrowsers() (temporary profiles, persistent contexts). */
export function registerDisposer(d: () => Promise<void>): void {
  disposers.add(d);
}

export type PwKind = "chromium-new-headless" | "chromium-headed" | "firefox-headless" | "firefox-headed";

async function pw(): Promise<typeof import("playwright")> {
  return import("playwright");
}

export async function probePlaywright(kind: PwKind): Promise<ProfileAvailability> {
  try {
    const p = await pw();
    const exe = kind.startsWith("chromium") ? p.chromium.executablePath() : p.firefox.executablePath();
    return existsSync(exe) ? ok() : no(`playwright ${kind.split("-")[0]} not installed (run npm run setup)`);
  } catch {
    return no("playwright not installed");
  }
}

const pwCache = new Map<PwKind, Promise<PwBrowser>>();
async function pwBrowser(kind: PwKind): Promise<PwBrowser> {
  let b = pwCache.get(kind);
  if (!b) {
    b = (async () => {
      const p = await pw();
      const headed = kind.endsWith("headed");
      const br = kind.startsWith("chromium")
        ? await p.chromium.launch({
            // channel "chromium" selects the full browser in "new headless" mode
            ...(headed ? {} : { channel: "chromium" }),
            headless: !headed,
            args: headed ? ["--window-position=40,40", "--window-size=1100,720"] : [],
          })
        : await p.firefox.launch({ headless: !headed });
      disposers.add(() => br.close());
      return br;
    })();
    pwCache.set(kind, b);
  }
  return b;
}

interface FirstResponse {
  status?: number;
  location?: string;
  debug?: string;
  bodyHead?: string;
}

function watchFirstResponse(page: PwPage): Promise<FirstResponse | undefined> {
  return page
    .waitForEvent("response", { predicate: (r) => r.request().isNavigationRequest() && r.frame() === page.mainFrame(), timeout: 30000 })
    .then(async (r) => {
      const h = await r.allHeaders().catch(() => ({}) as Record<string, string>);
      const out: FirstResponse = { status: r.status() };
      if (h["location"]) out.location = h["location"];
      if (h["x-ab-debug"]) out.debug = h["x-ab-debug"];
      const body = await r.text().catch(() => "");
      if (body) out.bodyHead = body.slice(0, 2048);
      return out;
    })
    .catch(() => undefined);
}

export interface PwOptions {
  kind: PwKind;
  /** Look "headed": override UA and sec-ch-ua (a "stealth-lite" evasion). */
  stealthLite?: boolean;
}

/** Playwright direct navigation (bot-class profiles). */
export async function runPlaywrightNav(ctx: CaseContext, opts: PwOptions): Promise<ClientResult> {
  const browser = await pwBrowser(opts.kind);
  const headers: Record<string, string> = {};
  if (ctx.testIp) headers[TEST_IP_HEADER] = ctx.testIp;
  if (opts.stealthLite) {
    headers["sec-ch-ua"] = `"Google Chrome";v="${CHROME_VERSION}", "Chromium";v="${CHROME_VERSION}", "Not_A Brand";v="24"`;
  }
  const context = await browser.newContext({
    ignoreHTTPSErrors: true,
    extraHTTPHeaders: headers,
    ...(opts.stealthLite ? { userAgent: CHROME_UA } : {}),
  });
  const started = Date.now();
  try {
    const page = await context.newPage();
    const first = watchFirstResponse(page);
    let error: string | undefined;
    try {
      await page.goto(ctx.url, { waitUntil: "domcontentloaded", timeout: ctx.timeoutMs });
    } catch (e) {
      error = String((e as Error).message).split("\n")[0]?.slice(0, 200);
    }
    // invisible challenge: give the page time to run its JS and land on the destination
    await ctx.waitForHit(4500);
    const f = await Promise.race([first, new Promise<undefined>((r) => setTimeout(() => r(undefined), 500))]);
    const res: ClientResult = { ...f, finalUrl: page.url(), durationMs: Date.now() - started };
    if (error && !f) res.error = error;
    return res;
  } finally {
    await context.close().catch(() => undefined);
  }
}

/** Move the mouse along a slightly curved, jittered path and click the element (human-like). */
async function humanClick(page: PwPage, selector: string): Promise<void> {
  const box = await page.locator(selector).boundingBox();
  if (!box) throw new Error("link not found on landing page");
  const tx = box.x + box.width * (0.3 + Math.random() * 0.4);
  const ty = box.y + box.height * (0.3 + Math.random() * 0.4);
  let x = 40 + Math.random() * 200;
  let y = 60 + Math.random() * 120;
  await page.mouse.move(x, y);
  const waypoints = 3 + Math.floor(Math.random() * 3);
  for (let i = 1; i <= waypoints; i++) {
    const f = i / waypoints;
    const nx = x + (tx - x) * f + (Math.random() - 0.5) * 30 * (1 - f);
    const ny = y + (ty - y) * f + (Math.random() - 0.5) * 30 * (1 - f);
    await page.mouse.move(nx, ny, { steps: 8 + Math.floor(Math.random() * 10) });
    await page.waitForTimeout(40 + Math.random() * 120);
  }
  x = tx;
  y = ty;
  await page.mouse.move(x, y, { steps: 4 });
  await page.waitForTimeout(120 + Math.random() * 250);
  await page.mouse.down();
  await page.waitForTimeout(50 + Math.random() * 70);
  await page.mouse.up();
}

/** Playwright headed: open a local landing page, click the link like a person (human_scripted). */
export async function runPlaywrightHuman(ctx: CaseContext, kind: PwKind): Promise<ClientResult> {
  const browser = await pwBrowser(kind);
  const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1000, height: 640 }, ...(ctx.testIp ? { extraHTTPHeaders: { [TEST_IP_HEADER]: ctx.testIp } } : {}) });
  const started = Date.now();
  try {
    const page = await context.newPage();
    await page.goto(ctx.landingUrl, { waitUntil: "load", timeout: ctx.timeoutMs });
    await page.waitForTimeout(500 + Math.random() * 800);
    await humanClick(page, "#go");
    // wait for dest/decoy (invisible challenge may add a moment)
    await ctx.waitForHit(Math.min(ctx.timeoutMs, 9000));
    return { finalUrl: page.url(), durationMs: Date.now() - started };
  } catch (e) {
    return { error: String((e as Error).message).split("\n")[0]?.slice(0, 200), durationMs: Date.now() - started };
  } finally {
    await context.close().catch(() => undefined);
  }
}

// ---- Puppeteer (chrome-headless-shell) ----

export function browsersDir(root: string): string {
  return join(root, ".browsers");
}

let pptrExe: Promise<string | undefined> | undefined;
export function puppeteerExecutable(root: string): Promise<string | undefined> {
  pptrExe ??= (async () => {
    try {
      const { getInstalledBrowsers, Browser } = await import("@puppeteer/browsers");
      const found = (await getInstalledBrowsers({ cacheDir: browsersDir(root) })).find((b) => b.browser === Browser.CHROMEHEADLESSSHELL);
      return found && existsSync(found.executablePath) ? found.executablePath : undefined;
    } catch {
      return undefined;
    }
  })();
  return pptrExe;
}

export async function probePuppeteer(root: string): Promise<ProfileAvailability> {
  return (await puppeteerExecutable(root)) ? ok() : no("chrome-headless-shell not installed (run npm run setup)");
}

type PptrBrowser = import("puppeteer-core").Browser;
let pptr: Promise<PptrBrowser> | undefined;

export async function runPuppeteer(ctx: CaseContext): Promise<ClientResult> {
  pptr ??= (async () => {
    const exe = await puppeteerExecutable(ctx.root);
    if (!exe) throw new Error("chrome-headless-shell not installed");
    const p = await import("puppeteer-core");
    const b = await p.launch({ executablePath: exe, headless: "shell", acceptInsecureCerts: true });
    disposers.add(() => b.close());
    return b;
  })();
  const browser = await pptr;
  const context = await browser.createBrowserContext();
  const started = Date.now();
  try {
    const page = await context.newPage();
    if (ctx.testIp) await page.setExtraHTTPHeaders({ [TEST_IP_HEADER]: ctx.testIp });
    let first: ClientResult | undefined;
    page.on("response", (r) => {
      if (first || !r.request().isNavigationRequest() || r.request().frame() !== page.mainFrame()) return;
      const h = r.headers();
      first = { status: r.status() };
      if (h["location"]) first.location = h["location"];
      if (h["x-ab-debug"]) first.debug = h["x-ab-debug"];
      r.text().then((t) => {
        if (first && t) first.bodyHead = t.slice(0, 2048);
      }, () => undefined);
    });
    let error: string | undefined;
    try {
      await page.goto(ctx.url, { waitUntil: "domcontentloaded", timeout: ctx.timeoutMs });
    } catch (e) {
      error = String((e as Error).message).split("\n")[0]?.slice(0, 200);
    }
    await ctx.waitForHit(4500);
    await new Promise((r) => setTimeout(r, 100));
    const res: ClientResult = { ...first, finalUrl: page.url(), durationMs: Date.now() - started };
    if (error && !first) res.error = error;
    return res;
  } finally {
    await context.close().catch(() => undefined);
  }
}
