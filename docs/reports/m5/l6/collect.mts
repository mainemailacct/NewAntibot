// T-062 evidence collector: drives the harness mouse-* trajectories through real headless Chromium via CDP
// (Input.dispatchMouseEvent, same as m3bots.ts), records the pointer events the page actually receives (real timestamps,
// real coalesced length), feeds them through the REAL sensor recorder and writes the l6 aggregates.
// Run from the repo root: npx tsx docs/reports/m5/l6/collect.mts [runs]
import { writeFileSync } from "node:fs";
import { chromium } from "playwright";
import { createRecorder } from "../../../../sensor/src/behavior/recorder.ts";
import { bezier, linear, replay, type Pt, type RecordedTrajectory } from "../../../../testing/harness/src/clients/trajectory.ts";
import { readFileSync } from "node:fs";

const runs = Number(process.argv[2] ?? 12);
const rec = JSON.parse(readFileSync("testing/harness/testdata/trajectory-human-1.json", "utf8")) as RecordedTrajectory;
/** Same selection as the harness `pathFor` (m3bots.ts). */
const pathFor = (kind: "linear" | "bezier" | "replay", a: { x: number; y: number }, b: { x: number; y: number }, ms: number, seed: number): Pt[] =>
  kind === "linear" ? linear(a, b, ms, 24) : kind === "bezier" ? bezier(a, b, ms, seed) : replay(rec, a, b);
type Rec = { type: string; t: number; x: number; y: number; co: number; trusted: boolean; pt: string };
const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

/** minimum-jerk human-shaped path (same family as the unit test); a scripted human model, dispatched through CDP like the bots. */
function humanModel(a: { x: number; y: number }, b: { x: number; y: number }, seed: number): Pt[] {
  let s = seed >>> 0;
  const rnd = (): number => ((s = (Math.imul(s, 1664525) + 1013904223) >>> 0) / 2 ** 32);
  const out: Pt[] = [];
  const dx = b.x - a.x, dy = b.y - a.y, len = Math.hypot(dx, dy);
  const nx = -dy / len, ny = dx / len;
  for (let el = 0; el <= 700; el += 7 + Math.floor(rnd() * 5)) {
    const tau = el / 700;
    const k = 10 * tau ** 3 - 15 * tau ** 4 + 6 * tau ** 5;
    const bow = Math.sin(Math.PI * k) * 22 + Math.sin(tau * 9) * 3;
    out.push({ x: a.x + dx * k + nx * bow + (rnd() - 0.5) * 1.4, y: a.y + dy * k + ny * bow + (rnd() - 0.5) * 1.4, t: el });
  }
  return out;
}

const KINDS = ["linear", "bezier", "replay", "human-model"] as const;

async function main(): Promise<void> {
  const browser = await chromium.launch({ headless: true, channel: "chromium", args: ["--disable-blink-features=AutomationControlled"], ignoreDefaultArgs: ["--enable-automation"] });
  const out: { profile: string; run: number; scene: string; l6: unknown }[] = [];
  try {
    for (const kind of KINDS) {
      for (let run = 0; run < runs; run++) {
        const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
        const page = await ctx.newPage();
        await page.setContent("<body style='margin:0'><div style='height:2000px'></div></body>");
        await page.evaluate(() => {
          const w = window as unknown as { __r: unknown[] };
          w.__r = [];
          for (const type of ["pointermove", "pointerdown", "pointerup"]) {
            addEventListener(type, (e) => {
              const p = e as PointerEvent;
              w.__r.push({ type, t: e.timeStamp, x: p.clientX, y: p.clientY, co: type === "pointermove" ? (p.getCoalescedEvents?.().length ?? 1) : 0, trusted: e.isTrusted, pt: p.pointerType });
            }, true);
          }
        });
        const cdp = await ctx.newCDPSession(page);
        const seed = 11 + run * 7919;
        const play = async (pts: Pt[], down: boolean): Promise<void> => {
          const t0 = Date.now();
          let first = true;
          for (const p of pts) {
            const wait = p.t - (Date.now() - t0);
            if (wait > 0) await sleep(wait);
            if (first && down) {
              await cdp.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: p.x, y: p.y });
              await cdp.send("Input.dispatchMouseEvent", { type: "mousePressed", x: p.x, y: p.y, button: "left", buttons: 1, clickCount: 1 });
            } else await cdp.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: p.x, y: p.y, ...(down ? { button: "left", buttons: 1 } : {}) });
            first = false;
          }
          const l = pts[pts.length - 1]!;
          if (down) await cdp.send("Input.dispatchMouseEvent", { type: "mouseReleased", x: l.x, y: l.y, button: "left", buttons: 0, clickCount: 1 });
        };
        const path = (a: { x: number; y: number }, b: { x: number; y: number }, ms: number): Pt[] => (kind === "human-model" ? humanModel(a, b, seed) : pathFor(kind, a, b, ms, seed));
        const scenes: [string, () => Promise<void>][] = [
          ["pow-wait", async () => { const p = path({ x: 180, y: 220 }, { x: 640, y: 420 }, 700); await play(p, false); const l = p[p.length - 1]!; await play([{ x: l.x, y: l.y, t: 0 }, { x: l.x, y: l.y, t: 60 }], true); }],
          ["puzzle-drag", async () => { await play(path({ x: 300, y: 500 }, { x: 760, y: 500 }, 900), true); }],
        ];
        for (const [scene, fn] of scenes) {
          await page.evaluate(() => ((window as unknown as { __r: unknown[] }).__r.length = 0));
          await fn();
          await sleep(80);
          const recs = (await page.evaluate(() => (window as unknown as { __r: Rec[] }).__r)) as Rec[];
          const r = createRecorder();
          for (const e of recs) r.feed({ type: e.type, isTrusted: e.trusted, t: e.t, x: e.x, y: e.y, pointerType: e.pt, ...(e.type === "pointermove" ? { coalesced: e.co } : {}) });
          out.push({ profile: kind === "human-model" ? "human-model" : `mouse-${kind}`, run, scene, l6: r.snapshot() });
        }
        await ctx.close();
      }
    }
  } finally {
    await browser.close();
  }
  // the committed human example payload (real-browser capture shape) for reference
  const ex = JSON.parse(readFileSync("contracts/schemas/examples/sensor-payload.m3-human.json", "utf8")) as { l6: unknown };
  out.push({ profile: "example-human", run: 0, scene: "example", l6: ex.l6 });
  writeFileSync("docs/reports/m5/l6/aggregates.json", JSON.stringify(out, null, 1));
  console.log(`wrote ${out.length} aggregates`);
}
void main();
