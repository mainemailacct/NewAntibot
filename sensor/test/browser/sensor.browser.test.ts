import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { chromium, firefox, webkit, type Browser, type BrowserType, type Page } from "playwright";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { build as esbuild } from "esbuild";
import { build } from "../../scripts/build.mjs";
import { startServer, type TestServer } from "../helpers/server.js";
import { lanAddress, startStun } from "../helpers/stun.js";

const here = dirname(fileURLToPath(import.meta.url));
const fixturesDir = join(here, "..", "fixtures");
const saveFixtures = process.env["SENSOR_SAVE_FIXTURES"] === "1";
// Headed (visible) browser windows only run on request (npm run test:browser:headed -w sensor).
const runHeaded = process.env["SENSOR_HEADED"] === "1" && process.env["SENSOR_SKIP_HEADED"] !== "1";
const stunHost = lanAddress();

interface Combo { engine: string; type: BrowserType; headless: boolean; launch?: Record<string, unknown> }
const combos: Combo[] = [
  { engine: "chromium", type: chromium, headless: true },
  { engine: "chromium", type: chromium, headless: false },
  { engine: "firefox", type: firefox, headless: true },
  { engine: "firefox", type: firefox, headless: false },
  { engine: "webkit", type: webkit, headless: true },
  { engine: "webkit", type: webkit, headless: false },
].filter((c) => c.headless || runHeaded);

let outDir = "";
let bundle = "";
let stunSrv: Awaited<ReturnType<typeof startStun>> | undefined;

beforeAll(async () => {
  outDir = mkdtempSync(join(tmpdir(), "ab-sensor-"));
  const r = await build({ outDir, obfuscate: process.env["SENSOR_NO_OBF"] !== "1" });
  bundle = r.path;
  stunSrv = await startStun();
});
afterAll(() => {
  stunSrv?.close();
  if (outDir) rmSync(outDir, { recursive: true, force: true });
});

async function open(c: Combo): Promise<Browser> {
  return c.type.launch({ headless: c.headless, ...(c.launch ?? {}) });
}

interface Run {
  page: Page;
  consoleErrors: string[];
  pageErrors: string[];
  requests: string[];
  violations: string[];
  finalUrl: string;
  wallMs: number;
}

async function visit(browser: Browser, srv: TestServer, instrument: boolean, expectPath = "/done"): Promise<Run> {
  const context = await browser.newContext();
  const page = await context.newPage();
  const run: Run = { page, consoleErrors: [], pageErrors: [], requests: [], violations: [], finalUrl: "", wallMs: 0 };
  // Firefox requests /favicon.ico itself, and default-src 'none' (img-src) blocks it: browser-initiated, not a sensor probe.
  const benign = (t: string): boolean => /favicon/i.test(t);
  page.on("console", (m) => {
    if (m.type() === "error" && !benign(m.text())) run.consoleErrors.push(m.text());
  });
  page.on("pageerror", (e) => run.pageErrors.push(String(e)));
  page.on("request", (r) => run.requests.push(r.url()));
  if (instrument) {
    await page.exposeFunction("__abViolation", (s: string) => {
      if (!benign(s)) run.violations.push(s);
    });
    await page.addInitScript(() => {
      document.addEventListener("securitypolicyviolation", (e) => {
        void (window as unknown as { __abViolation(s: string): void }).__abViolation(`${e.violatedDirective} ${e.blockedURI}`);
      });
    });
  }
  const t0 = Date.now();
  await page.goto(srv.origin + "/go");
  await page.waitForURL((u) => u.pathname === expectPath, { timeout: 15000 });
  run.wallMs = Date.now() - t0;
  run.finalUrl = page.url();
  return run;
}

const DUR_LIMIT = Number(process.env["SENSOR_DUR_LIMIT"] ?? 1000);
const results: Array<Record<string, unknown>> = [];

for (const c of combos) {
  const label = `${c.engine} ${c.headless ? "headless" : "headed"}`;
  describe(label, () => {
    let browser: Browser;
    let srv: TestServer;
    beforeAll(async () => {
      browser = await open(c);
      srv = await startServer(bundle);
      // First visit in a fresh browser process pays one-off GPU/font/audio initialisation; it is recorded
      // separately ("cold") and the measured runs below are warm, like a visitor with a running browser.
      const cold = await visit(browser, srv, false);
      const rec = srv.collected[0]!;
      console.log(`COLD ${label} dur=${(rec.payload as { dur: number }).dur} err=${JSON.stringify((rec.payload as { err?: string[] }).err ?? [])}`);
      await cold.page.context().close();
      srv.collected.length = 0;
      srv.htmlAt.length = 0;
    });
    afterAll(async () => {
      await browser?.close();
      await srv?.close();
    });

    it("collects a valid payload within budget, no CSP/console errors, same-origin only, redirect followed", async () => {
      const run = await visit(browser, srv, false);
      try {
        expect(run.finalUrl).toBe(srv.origin + "/done");
        expect(srv.collected).toHaveLength(1);
        const rec = srv.collected[0]!;
        expect(rec.envelopeErrors).toEqual([]);
        expect(rec.payloadErrors).toEqual([]);
        expect(rec.enc).toBe("gcm");
        const p = rec.payload as { dur: number; err?: string[]; build: string; l3?: Record<string, unknown>; l4?: Record<string, unknown>; l5?: Record<string, unknown> };
        console.log("DBG " + label + " dur=" + p.dur + " err=" + JSON.stringify(p.err));
        expect(p.build).toMatch(/^[0-9a-f]{12}$/);
        expect(p.dur).toBeLessThanOrEqual(DUR_LIMIT);
        const postDelay = rec.at - srv.htmlAt[0]!;
        expect(run.consoleErrors).toEqual([]);
        expect(run.pageErrors).toEqual([]);
        const origin = new URL(srv.origin).origin;
        for (const u of run.requests) expect(new URL(u).origin).toBe(origin);
        // paths limited to the sensor routes + page + redirect target
        for (const u of run.requests) expect(new URL(u).pathname).toMatch(/^\/(go|done|favicon\.ico|__ab\/s\/[0-9a-z.]+)$/);
        // privacy: no storage, no cookies written by the sensor
        expect(await run.page.context().cookies()).toEqual([]);
        expect(await run.page.evaluate(() => localStorage.length + sessionStorage.length)).toBe(0);
        expect(JSON.stringify(rec.payload)).not.toMatch(/\b(?:192\.168|10\.\d+|172\.(?:1[6-9]|2\d|3[01]))\.\d+\.\d+\b/);
        results.push({ label, dur: p.dur, postDelay, wallMs: run.wallMs, err: p.err ?? [], bytes: rec.bytes, webdriver: p.l3?.["webdriver"], autoGlobals: p.l3?.["autoGlobals"], cdp: p.l3?.["cdp"], nativeTamper: p.l3?.["nativeTamper"], headless: p.l3?.["headless"], iframe: p.l3?.["iframe"], wasm: p.l3?.["wasm"], webgl: (p.l4?.["webgl"] as Record<string, unknown> | undefined) && { vendor: (p.l4!["webgl"] as Record<string, unknown>)["vendor"], renderer: (p.l4!["webgl"] as Record<string, unknown>)["renderer"], ext: (p.l4!["webgl"] as Record<string, unknown>)["ext"] }, webgpu: p.l4?.["webgpu"], webrtc: p.l4?.["webrtc"], canvasNoise: (p.l4?.["canvas"] as Record<string, unknown> | undefined)?.["noise"], fonts: (p.l4?.["fonts"] as Record<string, unknown> | undefined)?.["n"], hw: p.l4?.["hw"], rtt: p.l5?.["rtt"] });
        console.log("RESULT " + JSON.stringify(results[results.length - 1]));
        if (saveFixtures) {
          mkdirSync(fixturesDir, { recursive: true });
          const out = JSON.parse(JSON.stringify(rec.payload)) as Record<string, unknown>;
          writeFileSync(join(fixturesDir, `${c.engine}-${c.headless ? "headless" : "headed"}.json`), JSON.stringify(out, null, 2) + "\n");
        }
      } finally {
        await run.page.context().close();
      }
    });

    it("raises no securitypolicyviolation events (instrumented page)", async () => {
      const before = srv.collected.length;
      const run = await visit(browser, srv, true);
      try {
        expect(run.violations).toEqual([]);
        expect(run.consoleErrors).toEqual([]);
        expect(srv.collected).toHaveLength(before + 1);
        expect(srv.collected[before]!.payloadErrors).toEqual([]);
      } finally {
        await run.page.context().close();
      }
    });

    it("retries the POST once after a failure", async () => {
      const before = srv.collected.length;
      srv.failCollect = srv.collectAttempts + 1;
      const run = await visit(browser, srv, false);
      try {
        expect(run.finalUrl).toBe(srv.origin + "/done");
        expect(srv.collected).toHaveLength(before + 1);
      } finally {
        srv.failCollect = 0;
        await run.page.context().close();
      }
    });

    it("falls back to /__ab/s/nojs?t=...&e=1 when the POST keeps failing", async () => {
      srv.failCollect = Infinity;
      const run = await visit(browser, srv, false, "/__ab/s/nojs");
      try {
        const u = new URL(run.finalUrl);
        expect(u.searchParams.get("e")).toBe("1");
        expect(u.searchParams.get("t")).toMatch(/^[\w-]+\.[\w-]+$/);
      } finally {
        srv.failCollect = 0;
        await run.page.context().close();
      }
    });
  });
}

// Complete data for calibration: the same probes with a 4 s deadline (nothing skipped), plus per-probe cost.
for (const c of combos) {
  const label = `${c.engine} ${c.headless ? "headless" : "headed"}`;
  describe(`full collection ${label}`, () => {
    it("every available probe completes and the payload validates; saves the .full fixture", async () => {
      const r = await esbuild({
        stdin: {
          contents: `import {collect} from "./src/collect.ts"; import {shapePayload} from "./src/shape.ts"; import {allProbes} from "./src/probes/index.ts";
            globalThis.__abFull = async () => { const cost = {}; const t0 = performance.now();
              const probes = allProbes.map((p) => ({ ...p, minBudget: 0, timeout: 3000, run: async (ctx) => { const a = performance.now(); try { await p.run(ctx); } finally { cost[p.name] = Math.round((performance.now() - a) * 10) / 10; } } }));
              const res = await collect(probes, { deadlineMs: 4000, stun: null, build: "fulltest" });
              return { payload: shapePayload(res.payload), cost, total: Math.round(performance.now() - t0) }; };`,
          resolveDir: join(here, "..", ".."), loader: "ts",
        },
        bundle: true, format: "iife", write: false, target: "es2019",
      });
      const browser = await open(c);
      const srv = await startServer(bundle);
      try {
        const page = await browser.newPage();
        await page.goto(srv.origin + "/done");
        await page.evaluate(r.outputFiles[0]!.text);
        // warm-up pass, then the measured one
        await page.evaluate(() => (globalThis as unknown as { __abFull(): Promise<unknown> }).__abFull());
        const out = (await page.evaluate(() => (globalThis as unknown as { __abFull(): Promise<unknown> }).__abFull())) as { payload: Record<string, unknown> & { err?: string[] }; cost: Record<string, number>; total: number };
        console.log(`FULL ${label} total=${out.total} cost=${JSON.stringify(out.cost)} err=${JSON.stringify(out.payload.err ?? [])}`);
        const { validatePayload } = await import("../helpers/schema.js");
        expect(validatePayload(out.payload)).toEqual([]);
        const pl = out.payload as { l3?: Record<string, unknown>; l4?: Record<string, unknown>; l5?: Record<string, unknown> };
        for (const k of ["webdriver", "autoGlobals", "cdp", "nativeTamper", "headless", "iframe", "wasm", "webcrypto"]) expect(pl.l3?.[k], `l3.${k}`).toBeDefined();
        for (const k of ["canvas", "webgl", "fonts", "hw", "screen", "mq"]) expect(pl.l4?.[k], `l4.${k}`).toBeDefined();
        for (const k of ["tz", "tzOffset", "lang", "langs", "ua", "rtt"]) expect(pl.l5?.[k], `l5.${k}`).toBeDefined();
        const allowedErr = /^(audio|webgpu|hw|rtt):/; // engine lacks the API (WebKit/Windows has no WebAudio) or no devices
        for (const e of out.payload.err ?? []) expect(e, "err " + e).toMatch(allowedErr);
        if (saveFixtures) {
          mkdirSync(fixturesDir, { recursive: true });
          writeFileSync(join(fixturesDir, `${c.engine}-${c.headless ? "headless" : "headed"}.full.json`), JSON.stringify(out.payload, null, 2) + "\n");
        }
      } finally {
        await browser.close();
        await srv.close();
      }
    });
  });
}

describe("WebRTC probe (unobfuscated bundle, long deadline)", () => {
  // The 250 ms collection budget is often too short for ICE gathering on a cold browser (see README), so the
  // srflx-only / no-LAN-leak logic is verified here with a generous deadline against the STUN stub.
  for (const [name, type] of [["chromium", chromium], ["firefox", firefox]] as const) {
    it.runIf(stunHost !== null)(`${name}: reports srflx IPs only and hasLocal, never host addresses`, async () => {
      const r = await esbuild({
        stdin: { contents: `import {collect} from "./src/collect.ts"; import {allProbes} from "./src/probes/index.ts"; (globalThis as unknown as Record<string, unknown>)["__abTest"] = {collect, probes: allProbes};`, resolveDir: join(here, "..", ".."), loader: "ts" },
        bundle: true, format: "iife", write: false, target: "es2019",
      });
      const browser = await type.launch({ headless: true });
      try {
        const page = await browser.newPage();
        await page.setContent("<body></body>");
        await page.evaluate(r.outputFiles[0]!.text);
        const out = await page.evaluate(
          async (stun) => {
            const t = (window as unknown as { __abTest: { collect: (p: unknown[], o: unknown) => Promise<{ payload: { l4?: { webrtc?: unknown } } }>; probes: Array<{ name: string }> } }).__abTest;
            const res = await t.collect(t.probes.filter((p) => p.name === "webrtc"), { deadlineMs: 4000, stun });
            return res.payload.l4?.webrtc;
          },
          `stun:${stunHost}:${stunSrv!.port}`,
        ) as { done: boolean; publicIps: string[]; hasLocal: boolean };
        console.log("WEBRTC " + name + " " + JSON.stringify({ ...out, publicIps: out.publicIps.length }));
        expect(out.done).toBe(true);
        expect(out.hasLocal).toBe(true);
        expect(out.publicIps).toEqual([stunHost]); // the address the STUN stub saw (srflx), nothing else
        expect(JSON.stringify(out)).not.toContain(".local");
        expect(JSON.stringify(out)).not.toContain("127.0.0.1");
      } finally {
        await browser.close();
      }
    });
  }
});
