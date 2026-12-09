import { describe, expect, it } from "vitest";
import { collect, setPath } from "../../src/collect.js";
import { shapePayload } from "../../src/shape.js";
import { hash64, sleep } from "../../src/util.js";
import type { Probe, SensorPayload } from "../../src/types.js";
import { validatePayload } from "../helpers/schema.js";

describe("hash64", () => {
  it("is deterministic, 16 hex chars and input sensitive", () => {
    expect(hash64("abc")).toBe(hash64("abc"));
    expect(hash64("abc")).toMatch(/^[0-9a-f]{16}$/);
    expect(hash64("abc")).not.toBe(hash64("abd"));
    expect(hash64("")).toMatch(/^[0-9a-f]{16}$/);
  });
});

describe("setPath", () => {
  it("creates nested objects and refuses prototype keys", () => {
    const o: Record<string, unknown> = {};
    setPath(o, "l3.headless.plugins", 3);
    expect(o).toEqual({ l3: { headless: { plugins: 3 } } });
    setPath(o, "__proto__.polluted", 1);
    setPath(o, "a.constructor", 1);
    expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined();
    expect(Object.keys(o["a"] as object)).toEqual([]);
  });
});

describe("collect", () => {
  it("merges probe output and records build/dur", async () => {
    const probes: Probe[] = [
      { name: "a", run: (c) => c.set("l3.webdriver", false) },
      { name: "b", run: async (c) => { await sleep(5); c.set("l4.canvas", { h: "00", noise: false }); } },
    ];
    const r = await collect(probes, { build: "abc123" });
    expect(r.payload).toMatchObject({ v: 1, build: "abc123", l3: { webdriver: false }, l4: { canvas: { h: "00" } } });
    expect(r.payload.err).toBeUndefined();
    expect(r.done.sort()).toEqual(["a", "b"]);
    expect(validatePayload(shapePayload(r.payload))).toEqual([]);
  });

  it("reports per-probe timings in perf.probes (T-027b) and the payload still validates", async () => {
    const probes: Probe[] = [
      { name: "fast", run: (c) => c.set("l3.webdriver", false) },
      { name: "slow", run: async (c) => { await sleep(20); c.set("l3.cdp", false); } },
    ];
    const r = await collect(probes);
    const perf = r.payload.perf as { probes: Record<string, number> };
    expect(Object.keys(perf.probes).sort()).toEqual(["fast", "slow"]);
    expect(perf.probes["slow"]).toBeGreaterThanOrEqual(15);
    expect(validatePayload(shapePayload(r.payload))).toEqual([]);
  });

  it("does not wait for optional probes beyond the grace period once essential probes are done", async () => {
    const probes: Probe[] = [
      { name: "essential", run: (c) => c.set("l3.webdriver", false) },
      { name: "slowOptional", optional: true, timeout: 5000, run: async () => { await sleep(2000); } },
    ];
    const t0 = Date.now();
    const r = await collect(probes, { deadlineMs: 1500 });
    expect(Date.now() - t0).toBeLessThan(400);
    expect(r.payload.err).toContain("slowOptional:timeout");
  });

  it("isolates throwing and rejecting probes into err codes", async () => {
    const probes: Probe[] = [
      { name: "sync", run: () => { throw new Error("boom"); } },
      { name: "async", run: async () => { throw new Error("boom"); } },
      { name: "ok", run: (c) => c.set("l3.cdp", false) },
    ];
    const r = await collect(probes);
    expect(r.payload.err).toEqual(expect.arrayContaining(["sync:error", "async:error"]));
    expect(r.payload.l3?.cdp).toBe(false);
  });

  it("times out slow probes per probe and keeps partial results", async () => {
    const probes: Probe[] = [
      { name: "slow", timeout: 20, run: async (c) => { c.set("l5.rtt", [1]); await sleep(500); c.set("l5.rtt", [1, 2]); } },
    ];
    const r = await collect(probes, { deadlineMs: 250 });
    expect(r.payload.err).toContain("slow:timeout");
    await sleep(30);
    expect(r.payload.l5?.rtt).toEqual([1]);
  });

  it("enforces the global deadline and omits unfinished probes", async () => {
    const t0 = Date.now();
    const probes: Probe[] = [
      { name: "fast", run: (c) => c.set("l3.webcrypto", true) },
      { name: "hang", timeout: 10_000, run: () => new Promise<void>(() => undefined) },
    ];
    const r = await collect(probes, { deadlineMs: 60 });
    expect(Date.now() - t0).toBeLessThan(400);
    expect(r.payload.l3?.webcrypto).toBe(true);
    expect(r.done).toEqual(["fast"]);
    expect(r.payload.err).toContain("hang:timeout");
    expect(r.payload.dur).toBeGreaterThanOrEqual(50);
  });

  it("runs critical probes first even when an earlier-listed probe blocks the thread past the deadline (T-027c)", async () => {
    const blocker: Probe = { name: "blocker", run() { const t = Date.now(); while (Date.now() - t < 80) { /* busy */ } } };
    const crit: Probe = { name: "crit", critical: true, run(ctx) { ctx.set("l3.webdriver", true); } };
    const r = await collect([blocker, crit], { deadlineMs: 40 });
    expect((r.payload as unknown as { l3?: { webdriver?: boolean } }).l3?.webdriver).toBe(true);
  });

  it("ignores writes after the deadline", async () => {
    let late: (() => void) | undefined;
    const probes: Probe[] = [
      { name: "late", timeout: 10_000, run: (c) => new Promise<void>((res) => { late = () => { c.set("l3.cdp", true); res(); }; }) },
    ];
    const r = await collect(probes, { deadlineMs: 30 });
    late?.();
    expect(r.payload.l3).toBeUndefined();
  });
});

describe("collect: hash probes (T-031)", () => {
  it("lets a hash probe start and finish after the base deadline, up to hashDeadlineMs; others are cut off", async () => {
    const probes: Probe[] = [
      { name: "essential", run: (c) => c.set("l3.webdriver", false) },
      { name: "slowOther", timeout: 10_000, run: async (c) => { await sleep(120); c.set("l3.cdp", true); } },
      { name: "hashA", hash: true, timeout: 10_000, run: async (c) => { await sleep(150); c.set("l4.canvas", { h: "aa", noise: false }); } },
    ];
    const r = await collect(probes, { deadlineMs: 60, hashDeadlineMs: 400 });
    expect(r.payload.l4?.canvas).toEqual({ h: "aa", noise: false });
    expect(r.payload.l3?.cdp).toBeUndefined(); // closed at the base deadline
    expect(r.payload.err).toContain("slowOther:timeout");
    expect(r.payload.dur).toBeGreaterThanOrEqual(140);
    expect(r.payload.dur).toBeLessThan(300);
  });

  it("does not extend the collection when every hash probe is already in", async () => {
    const probes: Probe[] = [{ name: "hashA", hash: true, run: (c) => c.set("l4.canvas", { h: "aa", noise: false }) }, { name: "x", run: (c) => c.set("l3.cdp", false) }];
    const t0 = Date.now();
    await collect(probes, { deadlineMs: 80, hashDeadlineMs: 900 });
    expect(Date.now() - t0).toBeLessThan(200);
  });

  it("a hash probe is cut off at hashDeadlineMs", async () => {
    const probes: Probe[] = [{ name: "hashA", hash: true, timeout: 10_000, run: () => new Promise<void>(() => undefined) }];
    const t0 = Date.now();
    const r = await collect(probes, { deadlineMs: 30, hashDeadlineMs: 120 });
    expect(Date.now() - t0).toBeGreaterThanOrEqual(100);
    expect(Date.now() - t0).toBeLessThan(400);
    expect(r.payload.err).toContain("hashA:timeout");
  });

  it("starts a hash probe after the base deadline when a synchronous probe overran it", async () => {
    const blocker: Probe = { name: "blocker", run() { const t = Date.now(); while (Date.now() - t < 80) { /* busy */ } } };
    const hashP: Probe = { name: "hashA", hash: true, run: (c) => c.set("l4.canvas", { h: "bb", noise: false }) };
    const r = await collect([blocker, hashP], { deadlineMs: 30, hashDeadlineMs: 300 });
    expect(r.payload.l4?.canvas).toEqual({ h: "bb", noise: false });
  });

  it("late probes start after everything else; gate probes hold the next probes back", async () => {
    const order: string[] = [];
    const probes: Probe[] = [
      { name: "late", late: true, run: () => { order.push("late"); } },
      { name: "gate", gate: true, timeout: 80, run: async () => { await sleep(20); order.push("gate"); } },
      { name: "plain", run: () => { order.push("plain"); } },
    ];
    await collect(probes, { deadlineMs: 300 });
    expect(order).toEqual(["gate", "plain", "late"]);
  });

  it("late probes wait until the critical and L3 probes have resolved (item 17)", async () => {
    const order: string[] = [];
    const probes: Probe[] = [
      { name: "late", late: true, run: () => { order.push("late"); } },
      { name: "crit", critical: true, run: () => { order.push("crit"); } },
      { name: "slowL3", l3: true, timeout: 200, run: async () => { await sleep(40); order.push("slowL3"); } },
      { name: "plain", run: () => { order.push("plain"); } },
    ];
    await collect(probes, { deadlineMs: 400 });
    expect(order).toEqual(["crit", "plain", "slowL3", "late"]);
  });

  it("a gate probe cannot hold the collection back beyond its timeout", async () => {
    const t0 = Date.now();
    const probes: Probe[] = [
      { name: "gate", gate: true, timeout: 40, run: () => new Promise<void>(() => undefined) },
      { name: "plain", run: (c) => c.set("l3.cdp", false) },
    ];
    const r = await collect(probes, { deadlineMs: 300 });
    expect(r.payload.l3?.cdp).toBe(false);
    expect(Date.now() - t0).toBeLessThan(250);
  });
});

describe("shapePayload", () => {
  it("drops non-finite numbers and truncates to schema limits", () => {
    const raw = {
      v: 1,
      dur: Number.NaN,
      l3: { autoGlobals: Array.from({ length: 80 }, (_, i) => "x".repeat(200) + i) },
      l4: { webgl: { vendor: "v".repeat(1000), renderer: "r".repeat(1000), ext: 3.0 }, fonts: { found: Array.from({ length: 300 }, (_, i) => `f${i}`) } },
      l5: { rtt: [1.23456, Infinity, 2], langs: Array.from({ length: 40 }, () => "en") },
    } as unknown as SensorPayload;
    const p = shapePayload(raw);
    expect(p.dur).toBeUndefined();
    expect(p.l3?.autoGlobals).toHaveLength(32);
    expect(p.l4?.webgl?.vendor).toHaveLength(256);
    expect(p.l4?.webgl?.renderer).toHaveLength(512);
    expect(p.l4?.fonts?.found).toHaveLength(128);
    expect(p.l5?.rtt).toEqual([1.235, 2]);
    expect(p.l5?.langs).toHaveLength(16);
    expect(validatePayload(p)).toEqual([]);
  });

  it("keeps the encoded size under 32 KB", () => {
    const raw = { v: 1, err: Array.from({ length: 40 }, (_, i) => "e" + i), l4: { fonts: { h: "x", n: 1, found: Array.from({ length: 128 }, () => "y".repeat(96)) } } } as unknown as SensorPayload;
    const p = shapePayload(raw);
    expect(new TextEncoder().encode(JSON.stringify(p)).length).toBeLessThanOrEqual(32 * 1024);
    expect(validatePayload(p)).toEqual([]);
  });

  it("never throws on hostile input", () => {
    const cyclic: Record<string, unknown> = { v: 1 };
    cyclic["l3"] = cyclic;
    expect(() => shapePayload(cyclic as unknown as SensorPayload)).not.toThrow();
    expect(shapePayload({} as SensorPayload).v).toBe(1);
  });
});
