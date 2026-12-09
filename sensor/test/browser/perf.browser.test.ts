// Opt-in critical-path measurement (T-031):
//   SENSOR_PERF=1 [SENSOR_PERF_RUNS=15] [SENSOR_PERF_COLD=4] [SENSOR_PERF_BASE=<dir with an older sensor/ tree>] [SENSOR_PERF_OUT=file.json]
//   npx vitest run test/browser/perf.browser.test.ts        (headless Chromium, Firefox, WebKit; never opens a window)
// With SENSOR_PERF_BASE the older bundle ("before") and the current one ("after") are measured interleaved on the same machine state, so
// background load affects both equally. Per engine: COLD visits (a fresh browser process each) and RUNS WARM visits (fresh context in the
// running browser). Reports per-probe ms (payload.perf.probes), `dur`, page->POST delay and device-hash completeness
// (canvas.h + webgl.renderer + fonts.h present in the payload).
import { describe, expect, it } from "vitest";
import { chromium, firefox, webkit, type BrowserType } from "playwright";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { cpus, tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { build } from "../../scripts/build.mjs";
import { startServer, type TestServer } from "../helpers/server.js";

const on = process.env["SENSOR_PERF"] === "1";
const RUNS = Number(process.env["SENSOR_PERF_RUNS"] ?? 15);
const COLD = Number(process.env["SENSOR_PERF_COLD"] ?? 4);
const BASE = process.env["SENSOR_PERF_BASE"] ?? "";
const OUT = process.env["SENSOR_PERF_OUT"] ?? "";

interface P { dur: number; err?: string[]; perf?: { probes?: Record<string, number>; boot?: number }; l4?: { canvas?: { h?: string }; webgl?: { renderer?: string }; fonts?: { h?: string } } }
interface Row { cold: boolean; post: number; p: P }

const cpuSample = (): { idle: number; total: number } => {
  let idle = 0;
  let total = 0;
  for (const c of cpus()) {
    idle += c.times.idle;
    total += c.times.user + c.times.nice + c.times.sys + c.times.idle + c.times.irq;
  }
  return { idle, total };
};
const pct = (a: number[], q: number): number => (a.length ? [...a].sort((x, y) => x - y)[Math.min(a.length - 1, Math.floor(q * (a.length - 1) + 0.5))]! : NaN);
const complete = (x: { p: P }): boolean => !!(x.p.l4?.canvas?.h && x.p.l4?.webgl?.renderer && x.p.l4?.fonts?.h);

async function visit(browser: Awaited<ReturnType<BrowserType["launch"]>>, srv: TestServer, cold: boolean): Promise<Row> {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  const before = srv.collected.length;
  await page.goto(srv.origin + "/go");
  await page.waitForURL((u) => u.pathname === "/done", { timeout: 30000 });
  const rec = srv.collected[before]!;
  const row = { cold, post: rec.at - srv.htmlAt[before]!, p: rec.payload as unknown as P };
  await ctx.close();
  return row;
}

function summarize(rows: Row[]): Record<string, unknown> {
  const warm = rows.filter((x) => !x.cold);
  const cold = rows.filter((x) => x.cold);
  const names = new Set<string>();
  for (const x of rows) for (const k of Object.keys(x.p.perf?.probes ?? {})) names.add(k);
  const probes: Record<string, number> = {};
  for (const k of names) probes[k] = pct(warm.map((x) => x.p.perf?.probes?.[k]).filter((v): v is number => typeof v === "number"), 0.5);
  const errs: Record<string, number> = {};
  for (const x of warm) for (const e of x.p.err ?? []) errs[e] = (errs[e] ?? 0) + 1;
  return {
    warmN: warm.length,
    warmCompletePct: Math.round((warm.filter(complete).length / Math.max(1, warm.length)) * 100),
    warmDurP50: pct(warm.map((x) => x.p.dur), 0.5),
    warmDurP90: pct(warm.map((x) => x.p.dur), 0.9),
    warmPostP50: pct(warm.map((x) => x.post), 0.5),
    warmPostP90: pct(warm.map((x) => x.post), 0.9),
    coldN: cold.length,
    coldCompletePct: Math.round((cold.filter(complete).length / Math.max(1, cold.length)) * 100),
    coldDurP50: pct(cold.map((x) => x.p.dur), 0.5),
    coldPostP50: pct(cold.map((x) => x.post), 0.5),
    probesP50: probes,
    errs,
  };
}

describe.runIf(on)("critical-path performance", () => {
  it("measures per-probe cost and device-hash completeness", async () => {
    const dirs: string[] = [];
    const variants: Array<{ name: string; bundle: string }> = [];
    if (BASE) {
      const oldBuild = (await import(pathToFileURL(join(BASE, "sensor", "scripts", "build.mjs")).href)) as { build: typeof build };
      const d = mkdtempSync(join(tmpdir(), "ab-perf-base-"));
      dirs.push(d);
      variants.push({ name: "before", bundle: (await oldBuild.build({ outDir: d })).path });
    }
    const dn = mkdtempSync(join(tmpdir(), "ab-perf-new-"));
    dirs.push(dn);
    variants.push({ name: "after", bundle: (await build({ outDir: dn })).path });

    const c0 = cpuSample();
    await new Promise((res) => setTimeout(res, 1000));
    const c1 = cpuSample();
    const report: Record<string, unknown> = { cpuAtStartPct: Math.round((1 - (c1.idle - c0.idle) / (c1.total - c0.total)) * 100), runs: RUNS, cold: COLD, cores: cpus().length };
    for (const [engine, type] of [["chromium", chromium], ["firefox", firefox], ["webkit", webkit]] as Array<[string, BrowserType]>) {
      const rows: Record<string, Row[]> = {};
      for (const v of variants) rows[v.name] = [];
      // cold: a fresh browser process per visit, variants alternating
      for (let i = 0; i < COLD; i++) {
        for (const v of variants) {
          const srv = await startServer(v.bundle);
          const browser = await type.launch({ headless: true });
          try {
            rows[v.name]!.push(await visit(browser, srv, true));
          } finally {
            await browser.close();
            await srv.close();
          }
        }
      }
      // warm: one running browser per variant, visits alternating (fresh context each)
      const live = [] as Array<{ v: (typeof variants)[number]; srv: TestServer; browser: Awaited<ReturnType<BrowserType["launch"]>> }>;
      for (const v of variants) live.push({ v, srv: await startServer(v.bundle), browser: await type.launch({ headless: true }) });
      try {
        for (const l of live) await visit(l.browser, l.srv, false); // discard: first visit of a process
        for (let i = 0; i < RUNS; i++) for (const l of live) rows[l.v.name]!.push(await visit(l.browser, l.srv, false));
      } finally {
        for (const l of live) {
          await l.browser.close();
          await l.srv.close();
        }
      }
      const e: Record<string, unknown> = {};
      for (const v of variants) e[v.name] = summarize(rows[v.name]!);
      report[engine] = e;
    }
    for (const d of dirs) rmSync(d, { recursive: true, force: true });
    console.log("PERF " + JSON.stringify(report));
    if (OUT) writeFileSync(OUT, JSON.stringify(report, null, 2));
    expect(report).toBeTruthy();
  }, 1_800_000);
});
