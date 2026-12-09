import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { parseEvent, toClickHouseTs } from "../src/clickhouse/event.js";
import { loadMigrations } from "../src/clickhouse/migrate.js";
import { generateEvent, makeRng } from "../src/clickhouse/synthetic.js";

const valid = () => generateEvent(makeRng(7), { orgId: "o1", linkIds: ["l1"] }, Date.UTC(2026, 10, 24, 12, 0, 0, 123));

describe("event mapping", () => {
  it("keeps nanosecond precision and converts offsets", () => {
    expect(toClickHouseTs("2026-11-24T12:00:00.123456789Z")).toBe("2026-11-24 12:00:00.123456789");
    expect(toClickHouseTs("2026-11-24T12:00:00Z")).toBe("2026-11-24 12:00:00.000000000");
    expect(toClickHouseTs("2026-11-24T14:00:00.5+02:00")).toBe("2026-11-24 12:00:00.500000000");
  });

  it("maps a valid event to a row with named-tuple signals", () => {
    const ev = { ...valid(), signals: [{ id: "x", layer: 2, score: 1, conf: 0.5, weight: 2, points: 1 }] };
    const r = parseEvent(JSON.stringify(ev));
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.row.signals).toEqual([{ id: "x", layer: 2, score: 1, conf: 0.5, weight: 2, points: 1 }]);
      expect(r.row.ts).toMatch(/^2026-11-24 12:00:00\.123\d{6}$/);
      expect(r.row.org_id).toBe("o1");
    }
  });

  it("accepts the bot_404 outcome (bot action notfound) as a BLOCK event", () => {
    const r = parseEvent(JSON.stringify({ ...valid(), action: "BLOCK", outcome: "bot_404", bot_action: "notfound" }));
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.row).toMatchObject({ action: "BLOCK", outcome: "bot_404", bot_action: "notfound" });
  });

  it("fills optional fields with defaults", () => {
    const { category, country, asn, features, ...rest } = valid();
    void category; void country; void asn; void features;
    const r = parseEvent(JSON.stringify(rest));
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.row).toMatchObject({ category: "", country: "", asn: 0, features: {} });
  });

  it("ingests M1 events without the M2 fields (phase defaults to request) and sensor-phase events", () => {
    const { phase, device_hash, sensor_ms, sensor_build, ...m1 } = valid();
    void phase; void device_hash; void sensor_ms; void sensor_build;
    const old = parseEvent(JSON.stringify(m1));
    expect(old.ok).toBe(true);
    if (old.ok) expect(old.row).toMatchObject({ phase: "request", device_hash: "", sensor_ms: 0, sensor_build: "" });
    const sens = parseEvent(JSON.stringify({ ...valid(), phase: "sensor", outcome: "sensor", device_hash: "d1", sensor_ms: 350, sensor_build: "b9" }));
    expect(sens.ok).toBe(true);
    if (sens.ok) expect(sens.row).toMatchObject({ phase: "sensor", outcome: "sensor", device_hash: "d1", sensor_ms: 350, sensor_build: "b9" });
    expect(parseEvent(JSON.stringify({ ...valid(), phase: "later" })).ok).toBe(false);
    expect(parseEvent(JSON.stringify({ ...valid(), sensor_ms: -1 })).ok).toBe(false);
  });

  it.each([
    ["malformed json", "{nope"],
    ["unknown key", JSON.stringify({ ...valid(), extra: 1 })],
    ["bad ip_hash", JSON.stringify({ ...valid(), ip_hash: "XYZ" })],
    ["bad action", JSON.stringify({ ...valid(), action: "MAYBE" })],
    ["bad ts", JSON.stringify({ ...valid(), ts: "yesterday" })],
    ["bad uuid", JSON.stringify({ ...valid(), event_id: "1" })],
    ["risk out of range", JSON.stringify({ ...valid(), risk: 101 })],
    ["not an object", "[1]"],
  ])("rejects %s", (_n, raw) => {
    const r = parseEvent(raw);
    expect(r.ok).toBe(false);
  });
});

describe("migrations", () => {
  it("substitutes the database name and splits statements", async () => {
    const stmts = await loadMigrations("ab_x");
    expect(stmts).toHaveLength(30);
    expect(stmts.join("\n")).not.toContain("{{db}}");
    expect(stmts.some((s) => s.includes("ab_x.decision_rollup_mv"))).toBe(true);
    await expect(loadMigrations("bad;name")).rejects.toThrow();
  });

  it("mirrors the contract's M2 DDL (event columns and decision_labels)", async () => {
    const contract = readFileSync(new URL("../../contracts/clickhouse/002_m2_sensor.sql", import.meta.url), "utf8")
      .replaceAll("antibot.", "ab_x.")
      .replace(/--[^\n]*/g, "");
    const norm = (x: string) => x.replace(/\s+/g, " ").replace(/ ?([(),]) ?/g, "$1").trim();
    const mine = norm((await loadMigrations("ab_x")).join(";"));
    for (const stmt of contract.split(/;\s*(?:\r?\n|$)/).map(norm).filter(Boolean)) expect(mine, stmt).toContain(stmt);
  });

  it("base table matches the contract DDL", async () => {
    const contract = readFileSync(new URL("../../contracts/clickhouse/001_decision_events.sql", import.meta.url), "utf8")
      .replace(/^CREATE DATABASE[^\n]*\n\n/, "")
      .replace("antibot.", "ab_x.")
      .trim()
      .replace(/;$/, "");
    const [first] = await loadMigrations("ab_x");
    expect(first).toBe(contract);
  });
});

describe("synthetic generator", () => {
  it("produces schema-valid events with a plausible human share", () => {
    const rng = makeRng(1);
    let human = 0;
    const n = 4000;
    for (let i = 0; i < n; i++) {
      const ev = generateEvent(rng, { orgId: "o", linkIds: ["a", "b"] }, Date.UTC(2026, 0, 1, 10) + i * 1000);
      const r = parseEvent(JSON.stringify(ev));
      expect(r.ok).toBe(true);
      if (ev.event_type === "decision" && ev.is_human) human++;
    }
    expect(human / n).toBeGreaterThan(0.7);
    expect(human / n).toBeLessThan(0.86);
  });
});
