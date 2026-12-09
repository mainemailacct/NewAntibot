import { randomBytes } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { BrowserContext, Page } from "playwright";
import { getServices } from "../services.js";
import type { BotAuthAgent, CaseContext, ClientResult, ProfileAvailability } from "../types.js";
import { probePwEngine } from "./m2bots.js";
import { registerDisposer } from "./browsers.js";
import { Jar, send, type Resp } from "./forge.js";
import { CHROME_HEADERS, withTestIp } from "./headers.js";
import { startUrl } from "./human.js";
import { parsePowPage, solvePow } from "./pow.js";
import { bezier, linear, replay, type Pt, type RecordedTrajectory } from "./trajectory.js";
import { agentHost } from "./webbotauth.js";

const ok = (): ProfileAvailability => ({ ok: true });
const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

// ---------------------------------------------------------------- HTTP helpers

function baseResult(page: Resp, sentAt = Date.now()): ClientResult {
  const res: ClientResult = { status: page.status, bodyHead: page.body.slice(0, 2048), sensorPageAt: sentAt };
  const debug = page.headers["x-ab-debug"];
  if (typeof debug === "string") res.debug = debug;
  const loc = page.headers["location"];
  if (typeof loc === "string") res.location = loc;
  return res;
}

const hdrs = (ctx: CaseContext, jar: Jar, extra: Record<string, string> = {}): Record<string, string> => ({
  ...withTestIp(CHROME_HEADERS, ctx.testIp),
  ...extra,
  ...(jar.header() ? { Cookie: jar.header() as string } : {}),
});

/** Request an absolute or edge-relative URL and make the outcome server see a destination/decoy hit (like a client following the redirect). */
async function follow(ctx: CaseContext, u: string): Promise<string> {
  const abs = new URL(u, ctx.edgeBase).toString();
  await send("GET", abs, {}).catch(() => undefined);
  return abs;
}

// ---------------------------------------------------------------- pow-farm / pow-refuser

/** Solve the PoW natively and post the answer at once (a farm: no wait, no input, no worker). */
export async function runPowFarm(ctx: CaseContext, mode: "farm" | "refuser"): Promise<ClientResult> {
  const started = Date.now();
  const jar = new Jar();
  try {
    const page = await send("GET", ctx.url, hdrs(ctx, jar));
    jar.absorb(page.headers);
    const res = baseResult(page);
    const pow = page.status === 200 ? parsePowPage(page.body, ctx.url) : undefined;
    if (!pow) return { ...res, durationMs: Date.now() - started };
    res.powPage = true;
    if (mode === "refuser") return { ...res, durationMs: Date.now() - started };
    const sol = solvePow(pow.body);
    res.powSolveMs = sol.ms;
    const origin = new URL(ctx.url).origin;
    const v = await send(
      "POST",
      new URL(pow.verifyPath, origin).toString(),
      hdrs(ctx, jar, { "Content-Type": "application/json", Origin: origin, Referer: ctx.url, "Sec-Fetch-Dest": "empty", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Site": "same-origin" }),
      JSON.stringify({ v: 1, t: pow.ticket, n: sol.nonce, ms: Math.max(1, Math.round(sol.ms)), h: sol.hashes }),
    );
    jar.absorb(v.headers);
    let u: string | undefined;
    try {
      u = (JSON.parse(v.body) as { u?: string }).u;
    } catch {
      /* no url */
    }
    if (u) res.finalUrl = await follow(ctx, u);
    else res.error = "verify returned no url";
    return { ...res, durationMs: Date.now() - started };
  } catch (e) {
    return { error: String((e as Error).message).slice(0, 200), durationMs: Date.now() - started };
  }
}

// ---------------------------------------------------------------- honeypot / enumeration / canary

const hrefs = (html: string): string[] => [...html.matchAll(/<a\b[^>]*\bhref\s*=\s*["']([^"']+)["']/gi)].map((m) => m[1] as string);

/** Follow every anchor of the first page (hidden honeypots included), then come back to the link. */
export async function runHoneypotCrawler(ctx: CaseContext): Promise<ClientResult> {
  const started = Date.now();
  const jar = new Jar();
  try {
    const first = await send("GET", ctx.url, hdrs(ctx, jar));
    jar.absorb(first.headers);
    let followed = 0;
    for (const h of hrefs(first.body)) {
      if (h.startsWith("#") || h.startsWith("javascript:") || h.startsWith("mailto:")) continue;
      const r = await send("GET", new URL(h, ctx.edgeBase).toString(), hdrs(ctx, jar, { Referer: ctx.url, "Sec-Fetch-Site": "same-origin" })).catch(() => undefined);
      if (r) jar.absorb(r.headers);
      followed++;
    }
    await sleep(150);
    const again = await send("GET", ctx.url, hdrs(ctx, jar));
    const res = baseResult(again);
    if (again.status >= 300 && again.status < 400 && res.location) res.finalUrl = await follow(ctx, res.location);
    ctx.log(`honeypot-crawler followed ${followed} anchors`);
    return { ...res, durationMs: Date.now() - started };
  } catch (e) {
    return { error: String((e as Error).message).slice(0, 200), durationMs: Date.now() - started };
  }
}

/** Sequential slug probes (404s) at a steady rhythm, then the real link. */
export async function runEnumerationScraper(ctx: CaseContext): Promise<ClientResult> {
  const started = Date.now();
  const jar = new Jar();
  try {
    const prefix = `zz${ctx.runId}${ctx.slug.slice(-3)}`;
    for (let i = 0; i < 16; i++) {
      const r = await send("GET", `${ctx.edgeBase}/${prefix}${String(i).padStart(4, "0")}`, hdrs(ctx, jar)).catch(() => undefined);
      if (r) jar.absorb(r.headers);
      await sleep(40);
    }
    const last = await send("GET", ctx.url, hdrs(ctx, jar));
    const res = baseResult(last);
    if (last.status >= 300 && last.status < 400 && res.location) res.finalUrl = await follow(ctx, res.location);
    return { ...res, durationMs: Date.now() - started };
  } catch (e) {
    return { error: String((e as Error).message).slice(0, 200), durationMs: Date.now() - started };
  }
}

/** Clicks the hidden canary link: one plain, browser-looking GET. */
export async function runCanaryClicker(ctx: CaseContext): Promise<ClientResult> {
  const started = Date.now();
  const jar = new Jar();
  try {
    const page = await send("GET", ctx.url, hdrs(ctx, jar, { Referer: ctx.edgeBase + "/" }));
    const res = baseResult(page);
    if (page.status >= 300 && page.status < 400 && res.location) res.finalUrl = await follow(ctx, res.location);
    return { ...res, durationMs: Date.now() - started };
  } catch (e) {
    return { error: String((e as Error).message).slice(0, 200), durationMs: Date.now() - started };
  }
}

// ---------------------------------------------------------------- Web Bot Auth

export type BotAuthVariant = "trusted" | "untrusted" | "invalid";

export function probeBotAuth(): ProfileAvailability {
  return getServices().botauth ? ok() : { ok: false, reason: "Web Bot Auth key directory not started (needs the runner services; see README: AB_BOTAUTH_TRUSTED, SSL_CERT_FILE)" };
}

/** The agent that signs for each variant: trusted -> trusted directory, untrusted -> second directory, invalid -> trusted host, wrong key. */
export function agentFor(variant: BotAuthVariant, b: NonNullable<ReturnType<typeof getServices>["botauth"]>): { agent: BotAuthAgent; wrongKey: boolean } {
  return variant === "untrusted" ? { agent: b.untrusted, wrongKey: false } : { agent: b.trusted, wrongKey: variant === "invalid" };
}

/**
 * An honest, self-identifying agent: an unsigned warm-up request (the edge fetches the key directory in the background and
 * never blocks on it), a short wait, then the signed request whose answer is the result.
 */
export async function runWebBotAuth(ctx: CaseContext, variant: BotAuthVariant): Promise<ClientResult> {
  const started = Date.now();
  const b = getServices().botauth;
  if (!b) return { error: "no key directory" };
  const { agent, wrongKey } = agentFor(variant, b);
  const jar = new Jar();
  const ua = { "User-Agent": "Mozilla/5.0 (compatible; HarnessAgent/1.0; +https://example.invalid/agent)" };
  try {
    const authority = new URL(ctx.url).host;
    const warm = await send("GET", ctx.url, hdrs(ctx, jar, { ...ua, ...agent.sign(authority, { wrongKey }) }));
    jar.absorb(warm.headers);
    await sleep(900);
    const signed = await send("GET", ctx.url, hdrs(ctx, jar, { ...ua, ...agent.sign(authority, { wrongKey }) }));
    const res = { ...baseResult(signed), signed: true };
    if (signed.status >= 300 && signed.status < 400 && res.location) res.finalUrl = await follow(ctx, res.location);
    ctx.log(`webbotauth-${variant}: agent ${agentHost(agent.origin)} -> ${signed.status}`);
    return { ...res, durationMs: Date.now() - started };
  } catch (e) {
    return { error: String((e as Error).message).slice(0, 200), durationMs: Date.now() - started };
  }
}

// ---------------------------------------------------------------- beacon-forger

/** A fabricated, too-perfect behaviour aggregate (architecture 16.2): straight constant-speed pointer, centred click, no coalescing. */
export function forgedBeacon(cid: string): string {
  return JSON.stringify({
    v: 1,
    cid,
    l6: {
      durMs: 4200,
      events: { n: 42, trusted: 42, untrusted: 0, types: ["pointermove", "pointerdown", "pointerup", "click"] },
      seq: { ok: true, firstType: "pointermove", violations: 0 },
      pointer: { n: 38, pathLen: 640, straightness: 1, speedCv: 0.01, accelCv: 0, jerk: 0, curvatureEntropy: 0, overshoots: 0, teleports: 0, idleMs: 0, coalesced: 1 },
      clicks: { n: 1, centerDist: [0], dwellMs: [50] },
      keys: { n: 0, dwellCv: 0, flightCv: 0, corrections: 0 },
      scroll: { n: 0, deltaCv: 0, inertial: false },
      motion: { available: false, samples: 0, noise: 0 },
      touch: { n: 0, radiusVar: 0, forceVar: 0 },
      drag: { n: 0, pathLen: 0, straightness: 0, speedCv: 0, overshoots: 0, durMs: 0 },
    },
    nav: { views: 1, dwellMs: 4200, visible: true },
  });
}

/** Take a click id from the destination redirect, then post a fabricated beacon for it, a replay, and one for a forged cid. */
export async function runBeaconForger(ctx: CaseContext): Promise<ClientResult> {
  const started = Date.now();
  const jar = new Jar();
  try {
    const page = await send("GET", ctx.url, hdrs(ctx, jar));
    jar.absorb(page.headers);
    const res = baseResult(page);
    const loc = res.location;
    const cid = loc ? new URL(loc, ctx.edgeBase).searchParams.get("ab_cid") : null;
    if (!cid || !loc) return { ...res, error: "no click id in the redirect (needs a tracking scenario and a clean client)", durationMs: Date.now() - started };
    const dest = new URL(loc, ctx.edgeBase);
    const post = (c: string): Promise<Resp> =>
      send("POST", `${ctx.edgeBase}/__ab/b/collect`, { "Content-Type": "text/plain;charset=UTF-8", Origin: dest.origin, "User-Agent": CHROME_HEADERS["User-Agent"] as string, ...(ctx.testIp ? withTestIp({}, ctx.testIp) : {}) }, forgedBeacon(c));
    const counts = { real: 0, replayed: 0, forged: 0 };
    await post(cid);
    counts.real++;
    await post(cid);
    counts.replayed++;
    const tampered = `${cid.slice(0, -1)}${cid.endsWith("A") ? "B" : "A"}`;
    await post(tampered);
    counts.forged++;
    await sleep(300);
    res.beacons = counts;
    res.finalUrl = await follow(ctx, loc);
    return { ...res, durationMs: Date.now() - started };
  } catch (e) {
    return { error: String((e as Error).message).slice(0, 200), durationMs: Date.now() - started };
  }
}

// ---------------------------------------------------------------- headless behaviour bots (mouse-linear / -bezier, input-replay)

export type MouseKind = "linear" | "bezier" | "replay";

const RECORDED = new Map<string, RecordedTrajectory>();
function recorded(root: string): RecordedTrajectory {
  let r = RECORDED.get(root);
  if (!r) {
    r = JSON.parse(readFileSync(join(root, "testdata", "trajectory-human-1.json"), "utf8")) as RecordedTrajectory;
    RECORDED.set(root, r);
  }
  return r;
}

/** UA + client hints of a normal Chrome of the same major version (hides the HeadlessChrome tell, like an evasion client). */
export function quietIdentity(major: string): { userAgent: string; extraHTTPHeaders: Record<string, string> } {
  return {
    userAgent: `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${major}.0.0.0 Safari/537.36`,
    extraHTTPHeaders: { "sec-ch-ua": `"Google Chrome";v="${major}", "Chromium";v="${major}", "Not_A Brand";v="24"` },
  };
}

/** Trajectory for a movement from `a` to `b` of the given kind (the same function drives the PoW wait and the puzzle drag). */
export function pathFor(kind: MouseKind, a: { x: number; y: number }, b: { x: number; y: number }, durationMs: number, root: string, seed: number): Pt[] {
  if (kind === "linear") return linear(a, b, durationMs, 24);
  if (kind === "bezier") return bezier(a, b, durationMs, seed);
  return replay(recorded(root), a, b);
}

/** Run a CDP movement with a 15 s cap (a detached page must not hang the case). */
function play(page: Page, pts: Pt[], opts: { down?: boolean; up?: boolean } = {}): Promise<void> {
  return Promise.race([playInner(page, pts, opts), sleep(15000)]);
}

async function playInner(page: Page, pts: Pt[], opts: { down?: boolean; up?: boolean } = {}): Promise<void> {
  const cdp = await page.context().newCDPSession(page);
  try {
    const t0 = Date.now();
    let first = true;
    for (const p of pts) {
      const wait = p.t - (Date.now() - t0);
      if (wait > 0) await sleep(wait);
      if (first && opts.down) {
        await cdp.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: p.x, y: p.y });
        await cdp.send("Input.dispatchMouseEvent", { type: "mousePressed", x: p.x, y: p.y, button: "left", buttons: 1, clickCount: 1 });
      } else {
        await cdp.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: p.x, y: p.y, ...(opts.down ? { button: "left", buttons: 1 } : {}) });
      }
      first = false;
    }
    const last = pts[pts.length - 1];
    if (last && opts.up) await cdp.send("Input.dispatchMouseEvent", { type: "mouseReleased", x: last.x, y: last.y, button: "left", buttons: 0, clickCount: 1 });
  } finally {
    await cdp.detach().catch(() => undefined);
  }
}

// T-033's real puzzle markup is a native `<input id="ab-slider" type="range">` (edge/internal/challenge/page.go); the mock puzzle
// (mock-m3.ts) draws a `#ab-handle` on a `#track`. Both are driven; the real one first.
const HANDLE = "#ab-slider, input[type=range], [data-ab-handle], #ab-handle, [role=slider]";
const NATIVE_THUMB_PX = 20; // approximate thumb width of a default range input (Chromium 16-20 px)

async function drag(page: Page, kind: MouseKind, root: string, seed: number): Promise<boolean> {
  const loc = page.locator(HANDLE).first();
  const h = await loc.boundingBox({ timeout: 4000 }).catch(() => null);
  if (!h) return false;
  const geo = await loc.evaluate((el) => {
    const input = el.tagName === "INPUT" && (el as unknown as { type: string }).type === "range" ? (el as unknown as { value: string; min: string; max: string }) : null;
    const r = (input ? el : (el.parentElement ?? el)).getBoundingClientRect();
    const frac = input ? (Number(input.value) - Number(input.min || 0)) / Math.max(1, Number(input.max || 100) - Number(input.min || 0)) : 0;
    return { native: input !== null, x: r.x, w: r.width, frac };
  });
  let a: { x: number; y: number };
  let b: { x: number; y: number };
  if (geo.native) {
    // a native range input is grabbed at its thumb (not at the middle of the box, which would jump the value)
    const usable = Math.max(1, geo.w - NATIVE_THUMB_PX);
    a = { x: geo.x + NATIVE_THUMB_PX / 2 + geo.frac * usable, y: h.y + h.height / 2 };
    b = { x: geo.x + geo.w - NATIVE_THUMB_PX / 2, y: a.y };
  } else {
    a = { x: h.x + h.width / 2, y: h.y + h.height / 2 };
    b = { x: Math.max(a.x + 40, geo.x + geo.w - h.width / 2 - 2), y: a.y };
  }
  await play(page, pathFor(kind, a, b, 900, root, seed), { down: true, up: true });
  return true;
}

export function probeChromiumHeadless(): Promise<ProfileAvailability> {
  return probePwEngine("chromium");
}

/**
 * Headless Chromium (new headless, automation switches hidden) opens the link and, on the PoW page and on the puzzle, moves
 * the mouse with the given trajectory through CDP `Input.dispatchMouseEvent` (trusted, but uncoalesced and without a real device).
 */
export async function runMouseBot(ctx: CaseContext, kind: MouseKind, dragKind: MouseKind = kind, headed = false): Promise<ClientResult> {
  const pw = await import("playwright");
  const started = Date.now();
  const browser = await pw.chromium.launch({
    headless: !headed,
    ...(headed ? { args: ["--window-position=40,40", "--window-size=1100,720", "--disable-blink-features=AutomationControlled"] } : { channel: "chromium" as const }),
    ...(headed ? {} : { args: ["--disable-blink-features=AutomationControlled"] }),
    ignoreDefaultArgs: ["--enable-automation"],
  });
  try {
    // new headless announces "HeadlessChrome" in the UA and in sec-ch-ua: an evasion client overrides both (as the stealth-lite profile does)
    const ver = browser.version().split(".")[0] ?? "131";
    // locale / timezone match the simulated residential US address (comcast): a careful bot does not fire geo-consistency signals
    const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 800 }, locale: "en-US", timezoneId: "America/New_York", ...quietIdentity(ver) });
    // Playwright's new headless does not trip the console-serialization CDP probe; this marker stands in for that side effect so the MOCK sensor
    // can fire l3.auto.cdp (the real sensor sees the real thing; an unknown global is inert there).
    await context.addInitScript("window.__ab_harness_cdp=1;");
    const page = await context.newPage();
    return await drivePage(ctx, page, kind, started, dragKind);
  } finally {
    await browser.close().catch(() => undefined);
  }
}

async function drivePage(ctx: CaseContext, page: Page, kind: MouseKind, started: number, dragKind: MouseKind = kind): Promise<ClientResult> {
  const res: ClientResult = {};
  page.on("response", (r) => {
    if (res.status !== undefined || !r.request().isNavigationRequest() || !new URL(r.url()).pathname.endsWith(`/${ctx.slug}`)) return;
    res.status = r.status();
    res.sensorPageAt = Date.now();
    const h = r.headers();
    if (h["location"]) res.location = h["location"];
    if (h["x-ab-debug"]) res.debug = h["x-ab-debug"];
    r.text().then((t) => {
      if (t) res.bodyHead = t.slice(0, 2048);
    }, () => undefined);
  });
  const seed = [...ctx.slug].reduce((s, c) => (s * 31 + c.charCodeAt(0)) >>> 0, 11);
  try {
    await page.goto(startUrl(ctx), { waitUntil: "domcontentloaded", timeout: ctx.timeoutMs });
  } catch (e) {
    if (res.status === undefined) res.error = String((e as Error).message).split("\n")[0]?.slice(0, 200);
  }
  let powSeen: number | undefined;
  let didPow = false;
  let didPuzzle = false;
  const deadline = Date.now() + Math.max(ctx.timeoutMs, 12000);
  for (;;) {
    const u = page.url();
    if (/\/__ab\/c\/p(\?|$)/.test(u)) {
      res.powPage = true;
      powSeen ??= Date.now();
      if (!didPow) {
        didPow = true;
        // PoW wait (0.3-1.5 s in the real page): synthetic pointer movement + a click at its end
        const pts = pathFor(kind, { x: 180, y: 220 }, { x: 640, y: 420 }, 700, ctx.root, seed);
        await play(page, pts).catch(() => undefined);
        const last = pts[pts.length - 1];
        if (last) await play(page, [{ x: last.x, y: last.y, t: 0 }, { x: last.x, y: last.y, t: 60 }], { down: true, up: true }).catch(() => undefined);
      }
    } else if (/\/__ab\/c\/z(\?|$)/.test(u)) {
      res.puzzlePage = true;
      if (powSeen && res.powSolveMs === undefined) res.powSolveMs = Date.now() - powSeen;
      if (!didPuzzle) {
        didPuzzle = true;
        if (!(await drag(page, dragKind, ctx.root, seed).catch(() => false))) ctx.log(`${kind}: puzzle handle not found (${HANDLE})`);
      }
    } else if (powSeen && res.powSolveMs === undefined) res.powSolveMs = Date.now() - powSeen;
    if (await ctx.waitForHit(150)) {
      await sleep(250 + ctx.lingerMs);
      break;
    }
    if (Date.now() > deadline) break;
  }
  return { ...res, finalUrl: page.url(), durationMs: Date.now() - started };
}

// ---------------------------------------------------------------- key-cloner

let clonerDir: string | undefined;
let clonerRuns = 0;

/** UA families the cloner rotates through (Chrome, Edge, Opera: three families on one device key). */
const ROTATION = [
  { ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", tz: "America/New_York", locale: "en-US", vp: { width: 1366, height: 768 }, cores: 8, mem: 8 },
  { ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0", tz: "Europe/Berlin", locale: "de-DE", vp: { width: 1920, height: 1080 }, cores: 12, mem: 16 },
  { ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 OPR/116.0.0.0", tz: "Asia/Tokyo", locale: "ja-JP", vp: { width: 1536, height: 864 }, cores: 4, mem: 4 },
  { ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36", tz: "America/Chicago", locale: "en-GB", vp: { width: 1280, height: 720 }, cores: 16, mem: 32 },
  { ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36 Edg/129.0.0.0", tz: "Australia/Sydney", locale: "en-AU", vp: { width: 1600, height: 900 }, cores: 6, mem: 8 },
];

/** Init script that makes the device hash differ per rotation index: canvas pixel noise + hardware numbers. */
export function rotationScript(i: number, cores: number, mem: number): string {
  return `(() => {
  const def = (o, k, v) => { try { Object.defineProperty(o, k, { get: () => v, configurable: true }); } catch (e) {} };
  def(Navigator.prototype, 'hardwareConcurrency', ${cores});
  def(Navigator.prototype, 'deviceMemory', ${mem});
  const og = HTMLCanvasElement.prototype.toDataURL;
  HTMLCanvasElement.prototype.toDataURL = function (...a) { const c = this.getContext('2d'); if (c) { c.fillStyle = 'rgba(${(i * 37) % 255},${(i * 91) % 255},${(i * 53) % 255},0.01)'; c.fillRect(0, 0, 1, 1); } return og.apply(this, a); };
})();`;
}

/**
 * Same IndexedDB (= same device key) across rotating fingerprints: one persistent profile directory for the whole run, a
 * different UA family, timezone, locale, viewport, hardware numbers and canvas noise on every case.
 */
export async function runKeyCloner(ctx: CaseContext): Promise<ClientResult> {
  const pw = await import("playwright");
  const started = Date.now();
  if (!clonerDir) {
    clonerDir = mkdtempSync(join(tmpdir(), "ab-harness-keyclone-"));
    registerDisposer(async () => {
      if (clonerDir) rmSync(clonerDir, { recursive: true, force: true });
      clonerDir = undefined;
      clonerRuns = 0;
    });
  }
  const i = clonerRuns++;
  const rot = ROTATION[i % ROTATION.length] as (typeof ROTATION)[number];
  const context: BrowserContext = await pw.chromium.launchPersistentContext(clonerDir, {
    headless: true,
    channel: "chromium",
    args: ["--disable-blink-features=AutomationControlled"],
    ignoreDefaultArgs: ["--enable-automation"],
    ignoreHTTPSErrors: true,
    userAgent: rot.ua,
    extraHTTPHeaders: { "sec-ch-ua": '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"' },
    locale: rot.locale,
    timezoneId: rot.tz,
    viewport: rot.vp,
  });
  try {
    await context.addInitScript(rotationScript(i, rot.cores, rot.mem));
    const page = context.pages()[0] ?? (await context.newPage());
    return await drivePage(ctx, page, "bezier", started);
  } finally {
    await context.close().catch(() => undefined);
  }
}

/** Unique random token for slugs of probes etc. */
export const token = (n = 6): string => randomBytes(n).toString("hex");
export { existsSync };
