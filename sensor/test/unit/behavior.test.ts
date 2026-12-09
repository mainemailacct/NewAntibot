import { describe, expect, it } from "vitest";
import { createRecorder, type RawEvent } from "../../src/behavior/recorder.js";
import { validatePayload } from "../helpers/schema.js";

let seed = 12345;
const rnd = (): number => {
  seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
  return seed / 2 ** 32;
};

const ev = (type: string, t: number, extra: Partial<RawEvent> = {}, isTrusted = true): RawEvent => ({ type, isTrusted, t, ...extra });

/** Human-like aimed movement: minimum-jerk speed profile along a bowed path with sub-pixel jitter, then press, release, click. */
function human(r: ReturnType<typeof createRecorder>, t0 = 1000, from = [100, 100], to = [620, 380]): number {
  const dur = 600;
  let t = t0;
  const dx = to[0]! - from[0]!;
  const dy = to[1]! - from[1]!;
  const len = Math.hypot(dx, dy);
  const nx = -dy / len;
  const ny = dx / len;
  let first = true;
  for (let el = 0; el <= dur; el += 7 + Math.floor(rnd() * 5)) {
    const tau = el / dur;
    const s = 10 * tau ** 3 - 15 * tau ** 4 + 6 * tau ** 5;
    const bow = Math.sin(Math.PI * s) * 22 + Math.sin(tau * 9) * 3;
    const x = from[0]! + dx * s + nx * bow + (rnd() - 0.5) * 1.4;
    const y = from[1]! + dy * s + ny * bow + (rnd() - 0.5) * 1.4;
    t = t0 + el;
    r.feed(ev("pointermove", t, { x, y, pointerType: "mouse", coalesced: first ? 1 : 1 + Math.floor(rnd() * 5) }));
    first = false;
  }
  const rect = { left: to[0]! - 50, top: to[1]! - 20, width: 100, height: 40 };
  r.feed(ev("pointerdown", t + 20, { x: to[0]! + 6, y: to[1]! - 4, pointerType: "mouse", rect }));
  r.feed(ev("pointerup", t + 20 + 96, { x: to[0]! + 6, y: to[1]! - 4, pointerType: "mouse" }));
  r.feed(ev("click", t + 20 + 97, { x: to[0]! + 6, y: to[1]! - 4, detail: 1, rect }));
  return t + 120;
}

describe("behavior recorder", () => {
  it("natural human-like pointer path", () => {
    const r = createRecorder();
    human(r);
    const b = r.snapshot();
    expect(b.events!.untrusted).toBe(0);
    expect(b.events!.trusted).toBe(b.events!.n);
    expect(b.events!.types).toEqual(["pointermove", "pointerdown", "pointerup", "click"]);
    expect(b.seq).toMatchObject({ ok: true, firstType: "pointermove", violations: 0 });
    expect(b.pointer!.straightness).toBeGreaterThan(0.8);
    expect(b.pointer!.straightness).toBeLessThan(0.995);
    expect(b.pointer!.speedCv).toBeGreaterThan(0.4);
    expect(b.pointer!.accelCv).toBeGreaterThan(0.5);
    expect(b.pointer!.curvatureEntropy).toBeGreaterThan(1.2);
    expect(b.pointer!.teleports).toBe(0);
    expect(b.pointer!.coalesced).toBeGreaterThan(1.5);
    expect(b.clicks!.n).toBe(1);
    expect(b.clicks!.dwellMs).toEqual([96]);
    expect(b.clicks!.centerDist![0]).toBeGreaterThan(0.05);
    expect(b.clicks!.centerDist![0]).toBeLessThan(0.3);
    expect(validatePayload({ v: 1, l6: b })).toEqual([]);
  });

  it("straight constant-speed movement (naive bot)", () => {
    const r = createRecorder();
    for (let i = 0; i <= 50; i++) r.feed(ev("pointermove", 1000 + i * 10, { x: 100 + i * 10, y: 100 + i * 5, pointerType: "mouse", coalesced: 1 }));
    const b = r.snapshot();
    expect(b.pointer!.straightness).toBeGreaterThan(0.999);
    expect(b.pointer!.speedCv).toBeLessThan(0.02);
    expect(b.pointer!.accelCv).toBeLessThan(0.5);
    expect(b.pointer!.curvatureEntropy).toBe(0);
    expect(b.pointer!.coalesced).toBe(1);
    expect(b.pointer!.teleports).toBe(0);
  });

  it("teleport clicks: pointer appears at the target and clicks at once", () => {
    const r = createRecorder();
    r.feed(ev("pointermove", 1000, { x: 10, y: 10, pointerType: "mouse" }));
    r.feed(ev("pointerdown", 1010, { x: 800, y: 600, pointerType: "mouse", rect: { left: 700, top: 560, width: 200, height: 80 } }));
    r.feed(ev("pointerup", 1020, { x: 800, y: 600, pointerType: "mouse" }));
    r.feed(ev("click", 1021, { x: 800, y: 600, detail: 1, rect: { left: 700, top: 560, width: 200, height: 80 } }));
    r.feed(ev("pointermove", 1100, { x: 20, y: 700, pointerType: "mouse" }));
    r.feed(ev("pointermove", 1108, { x: 900, y: 40, pointerType: "mouse" }));
    const b = r.snapshot();
    expect(b.pointer!.teleports).toBe(3);
    expect(b.clicks!.centerDist).toEqual([0]);
    expect(b.pointer!.n).toBe(3);
  });

  it("untrusted (dispatchEvent) events are counted but never aggregated", () => {
    const r = createRecorder();
    for (let i = 0; i < 20; i++) r.feed(ev("pointermove", 100 + i * 8, { x: i * 10, y: i * 10, pointerType: "mouse" }, false));
    r.feed(ev("click", 400, { detail: 0 }, false));
    const b = r.snapshot();
    expect(b.events).toMatchObject({ n: 21, trusted: 0, untrusted: 21 });
    expect(b.pointer!.n).toBe(0);
    expect(b.pointer!.pathLen).toBe(0);
    expect(b.clicks!.n).toBe(0);
    expect(b.seq!.firstType).toBe("");
  });

  it("keyboard-only: no pointer data, keyboard activation is not a sequence violation", () => {
    const r = createRecorder();
    let t = 1000;
    for (const [code, hold, gap] of [[1, 92, 140], [2, 71, 210], [3, 118, 95], [4, 83, 260], [5, 101, 130]] as const) {
      r.feed(ev("keydown", t, { kc: code, repeat: false, corr: false }));
      r.feed(ev("keyup", t + hold, { kc: code }));
      t += hold + gap;
    }
    r.feed(ev("keydown", t, { kc: 99, corr: true }));
    r.feed(ev("keyup", t + 80, { kc: 99 }));
    r.feed(ev("keydown", t + 300, { kc: 13 }));
    r.feed(ev("click", t + 301, { detail: 0, x: 0, y: 0 }));
    r.feed(ev("keyup", t + 380, { kc: 13 }));
    const b = r.snapshot();
    expect(b.keys!.n).toBe(7);
    expect(b.keys!.corrections).toBe(1);
    expect(b.keys!.dwellCv).toBeGreaterThan(0.1);
    expect(b.keys!.flightCv).toBeGreaterThan(0.1);
    expect(b.pointer!.n).toBe(0);
    expect(b.seq).toMatchObject({ ok: true, violations: 0, firstType: "keydown" });
    expect(b.clicks!.centerDist).toEqual([]);
    expect(JSON.stringify(b)).not.toMatch(/Backspace|Enter/);
  });

  it("uniform keystrokes have ~0 timing variation", () => {
    const r = createRecorder();
    for (let i = 0; i < 20; i++) {
      r.feed(ev("keydown", 1000 + i * 100, { kc: 65 + (i % 5) }));
      r.feed(ev("keyup", 1000 + i * 100 + 50, { kc: 65 + (i % 5) }));
    }
    const b = r.snapshot();
    expect(b.keys!.dwellCv).toBeLessThan(0.01);
    expect(b.keys!.flightCv).toBeLessThan(0.01);
  });

  it("touch: contact radius / force variance, no teleports for consecutive taps", () => {
    const r = createRecorder();
    let t = 1000;
    for (let i = 0; i < 6; i++) {
      const x = 40 + i * 50;
      r.feed(ev("pointerdown", t, { x, y: 300, pointerType: "touch", radius: 10 + rnd() * 6, force: 0.3 + rnd() * 0.4 }));
      r.feed(ev("pointermove", t + 10, { x: x + 2, y: 301, pointerType: "touch", radius: 11 + rnd() * 5, force: 0.4 + rnd() * 0.3, coalesced: 2 }));
      r.feed(ev("pointerup", t + 60, { x: x + 2, y: 301, pointerType: "touch" }));
      r.feed(ev("click", t + 61, { x: x + 2, y: 301, detail: 1 }));
      t += 400;
    }
    const b = r.snapshot();
    expect(b.touch!.n).toBe(12);
    expect(b.touch!.radiusVar).toBeGreaterThan(0.5);
    expect(b.touch!.forceVar).toBeGreaterThan(0.005);
    expect(b.pointer!.teleports).toBe(0);
    expect(b.seq!.ok).toBe(true);
  });

  it("impossible sequences are counted", () => {
    const r = createRecorder();
    r.feed(ev("pointermove", 1000, { x: 5, y: 5 }));
    r.feed(ev("click", 1010, { x: 5, y: 5, detail: 1 })); // click without a press/release
    r.feed(ev("pointerup", 1020, { x: 5, y: 5 })); // release without a press
    r.feed(ev("pointerdown", 1030, { x: 5, y: 5 }));
    r.feed(ev("pointerdown", 1031, { x: 5, y: 5 })); // second press
    const b = r.snapshot();
    expect(b.seq!.ok).toBe(false);
    expect(b.seq!.violations).toBe(3);
  });

  it("a keyup that continues a keypress from the previous page is not a violation", () => {
    const r = createRecorder();
    r.feed(ev("keyup", 10, { kc: 13 }));
    expect(r.snapshot().seq).toMatchObject({ ok: true, firstType: "keyup" });
  });

  it("wheel: uniform deltas vs inertial scrolling", () => {
    const bot = createRecorder();
    for (let i = 0; i < 8; i++) bot.feed(ev("wheel", 1000 + i * 100, { dy: 100 }));
    expect(bot.snapshot().scroll).toMatchObject({ deltaCv: 0, inertial: false });
    const pad = createRecorder();
    for (let i = 0; i < 12; i++) pad.feed(ev("wheel", 1000 + i * 16, { dy: 80 * 0.8 ** i }));
    pad.feed(ev("scroll", 1200));
    const s = pad.snapshot().scroll!;
    expect(s.inertial).toBe(true);
    expect(s.deltaCv).toBeGreaterThan(0.3);
    expect(s.n).toBe(1);
  });

  it("device motion noise", () => {
    const r = createRecorder();
    for (let i = 0; i < 30; i++) r.feed(ev("devicemotion", 1000 + i * 16, { mag: 9.8 + (rnd() - 0.5) * 0.2 }));
    const m = r.snapshot().motion!;
    expect(m.available).toBe(true);
    expect(m.samples).toBe(30);
    expect(m.noise).toBeGreaterThan(0.01);
    expect(createRecorder().snapshot().motion).toEqual({ available: false, samples: 0, noise: 0 });
  });

  it("overshoot: the pointer passes the target and returns", () => {
    const r = createRecorder();
    for (let i = 0; i <= 30; i++) r.feed(ev("pointermove", 1000 + i * 8, { x: 100 + i * 15, y: 200 + rnd() * 2 })); // up to x=550
    for (let i = 1; i <= 8; i++) r.feed(ev("pointermove", 1240 + i * 8, { x: 550 - i * 2, y: 200 })); // back 16 px
    r.feed(ev("pointerdown", 1320, { x: 534, y: 200 }));
    expect(r.snapshot().pointer!.overshoots).toBe(1);
    const direct = createRecorder();
    for (let i = 0; i <= 30; i++) direct.feed(ev("pointermove", 1000 + i * 8, { x: 100 + i * 15, y: 200 + rnd() * 2 }));
    direct.feed(ev("pointerdown", 1250, { x: 550, y: 200 }));
    expect(direct.snapshot().pointer!.overshoots).toBe(0);
  });

  it("drag aggregates", () => {
    const r = createRecorder();
    r.feed(ev("pointerdown", 1000, { x: 50, y: 50 }));
    for (let i = 1; i <= 40; i++) r.feed(ev("pointermove", 1000 + i * 12, { x: 50 + i * 8, y: 50 + Math.sin(i / 5) * 20 + rnd(), pointerType: "mouse" }));
    r.feed(ev("pointerup", 1500, { x: 370, y: 60 }));
    const d = r.snapshot().drag!;
    expect(d.n).toBe(1);
    expect(d.pathLen).toBeGreaterThan(320);
    expect(d.straightness).toBeGreaterThan(0.8);
    expect(d.straightness).toBeLessThan(1);
    expect(d.durMs).toBeGreaterThan(400);
  });

  it("idle gaps and pointer-left resets", () => {
    const r = createRecorder();
    r.feed(ev("pointermove", 1000, { x: 10, y: 10 }));
    r.feed(ev("pointermove", 1010, { x: 20, y: 12 }));
    r.feed(ev("pointermove", 1510, { x: 30, y: 14 })); // 500 ms of idle
    r.reset(); // pointer left the window
    r.feed(ev("pointermove", 1600, { x: 900, y: 700 })); // re-entry far away: not a teleport
    const b = r.snapshot();
    expect(b.pointer!.idleMs).toBe(500);
    expect(b.pointer!.teleports).toBe(0);
  });

  it("memory is bounded and counts are capped on a 250k event flood", () => {
    const r = createRecorder();
    for (let i = 0; i < 250000; i++) r.feed(ev(i % 2 ? "pointermove" : "wheel", i, { x: i % 900, y: (i * 7) % 700, dy: i % 50, coalesced: 1 }));
    const b = r.snapshot();
    expect(b.events!.n).toBeLessThanOrEqual(100000);
    expect(b.pointer!.n).toBeLessThanOrEqual(100000);
    expect(b.events!.types!.length).toBeLessThanOrEqual(16);
    expect(JSON.stringify(b).length).toBeLessThan(2000);
    expect(validatePayload({ v: 1, l6: b })).toEqual([]);
  });

  it("maxMs stops recording; stop() freezes", () => {
    let now = 0;
    const r = createRecorder({ now: () => now, maxMs: 100 });
    r.feed(ev("keydown", 1, { kc: 1 }));
    now = 150;
    r.feed(ev("keydown", 150, { kc: 2 }));
    expect(r.snapshot().keys!.n).toBe(1);
    expect(r.snapshot().durMs).toBe(150);
    const s = createRecorder();
    s.stop();
    s.feed(ev("keydown", 1, { kc: 1 }));
    expect(s.snapshot().events!.n).toBe(0);
  });

  it("an empty recording is a valid, neutral object", () => {
    const b = createRecorder().snapshot();
    expect(b.events).toMatchObject({ n: 0, trusted: 0, untrusted: 0, types: [] });
    expect(b.seq).toMatchObject({ ok: true, violations: 0 });
    expect(validatePayload({ v: 1, l6: b })).toEqual([]);
  });
  describe("timing-independent synthetic evidence (architecture 18.4)", () => {
    type P = { stepCv?: number; turnMax?: number; speedCv: number };
    const ptr = (r: ReturnType<typeof createRecorder>): P => r.snapshot().pointer as unknown as P;

    it("interpolated path with CDP-jittered timestamps: stepCv ~ 0, turnMax ~ 0, speedCv high", () => {
      const r = createRecorder();
      let t = 1000;
      for (let i = 0; i <= 30; i++) {
        t += 4 + rnd() * 30; // jittered arrival times
        r.feed(ev("pointermove", t, { x: 100 + i * 12, y: 100 + i * 6, pointerType: "mouse", coalesced: 1 }));
      }
      const p = ptr(r);
      expect(p.speedCv).toBeGreaterThan(0.1);
      expect(p.stepCv).toBeLessThan(0.01);
      expect(p.turnMax).toBeLessThan(0.001);
      expect(validatePayload({ v: 1, l6: r.snapshot() })).toEqual([]);
    });

    it("human-like jittered path: large stepCv and turnMax", () => {
      const r = createRecorder();
      human(r);
      const p = ptr(r);
      expect(p.stepCv).toBeGreaterThan(0.3);
      expect(p.turnMax).toBeGreaterThan(0.1);
      expect(Number.isFinite(p.stepCv)).toBe(true);
      expect(validatePayload({ v: 1, l6: r.snapshot() })).toEqual([]);
    });

    it("omits the fields with fewer than 3 steps", () => {
      const r = createRecorder();
      r.feed(ev("pointermove", 10, { x: 1, y: 1, pointerType: "mouse" }));
      r.feed(ev("pointermove", 20, { x: 5, y: 5, pointerType: "mouse" }));
      const p = ptr(r);
      expect(p.stepCv).toBeUndefined();
      expect(p.turnMax).toBeUndefined();
    });
  });
});
