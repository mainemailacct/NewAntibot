import { describe, expect, it } from "vitest";
import {
  breakdownQuery, decisionsQuery, planScope, phaseEventsQuery, decodeCursor, encodeCursor, factsQuery, gapFill, DIMENSIONS, overviewQuery,
  timeseriesQuery, PAGE_OUTCOMES, type Scope,
} from "../src/clickhouse/queries.js";
import { overviewQuerySchema, timeseriesQuerySchema, breakdownQuerySchema, decisionsQuerySchema } from "../src/modules/analytics/params.js";
import { csvCell, csvHeader, csvRow, CSV_COLUMNS } from "../src/modules/analytics/export.js";

const scope = (hours: number, extra: Partial<Scope> = {}): Scope => {
  const to = new Date("2026-11-24T10:30:00Z");
  return { db: "ab_t", orgId: "org'; DROP TABLE x;--", from: new Date(to.getTime() - hours * 3600_000), to, ...extra };
};

describe("query builders", () => {
  it("never interpolates user input", () => {
    const q = overviewQuery(scope(2, { linkId: "l'1" }));
    expect(q.sql).not.toContain("DROP");
    expect(q.sql).not.toContain("l'1");
    expect(q.params.orgId).toContain("DROP");
    expect(q.sql).toContain("{orgId:String}");
    expect(q.sql).toContain("{linkId:String}");
  });

  it("uses the raw table for short ranges and the rollup for long ones", () => {
    const short = factsQuery(scope(24), ["action"], ["clicks"], "hour");
    expect(short.sql).toContain("ab_t.decision_events");
    expect(short.sql).not.toContain("decision_rollup");
    const long = factsQuery(scope(24 * 10), ["action"], ["clicks"], "hour");
    expect(long.sql).toContain("ab_t.decision_rollup");
    expect(long.sql).toContain("UNION ALL");
    expect(long.params.rollFrom).toBe("2026-11-14 11:00:00.000");
    expect(long.params.rollTo).toBe("2026-11-24 10:00:00.000");
  });

  it("counts bot_404 (action BLOCK) as bot traffic, like block and tarpit, and never as an interstitial page", () => {
    const q = factsQuery(scope(2), ["action"], ["bots", "finals"], "hour");
    expect(q.sql).toContain("action IN ('BLOCK','DECEIVE')");
    expect(q.sql).not.toContain("bot_404");
    expect(PAGE_OUTCOMES as readonly string[]).not.toContain("bot_404");
  });

  it("minute granularity always reads raw rows", () => {
    expect(timeseriesQuery(scope(24 * 3), "minute").sql).not.toContain("decision_rollup");
  });

  it("whitelists breakdown dimensions", () => {
    for (const d of Object.keys(DIMENSIONS) as (keyof typeof DIMENSIONS)[]) {
      expect(breakdownQuery(scope(1), d).sql).toMatch(d === "action" ? / AS key/ : new RegExp(`${DIMENSIONS[d]} AS key`));
    }
    expect(breakdownQuerySchema.safeParse({ dimension: "ip_hash; drop" }).success).toBe(false);
  });

  it("builds the request-phase page and the sensor lookup with bound parameters", () => {
    const q = decisionsQuery({ db: "ab_t", orgId: "o" }, {
      limit: 10, cursor: { ts: "2026-11-24 10:00:00.000000001", id: "0192e000-0000-7000-8000-000000000000" },
    });
    expect(q.sql).toContain("(ts, event_id) < (");
    expect(q.sql).toContain("phase = 'request'");
    expect(q.params).toMatchObject({ lim: 11, cid: "0192e000-0000-7000-8000-000000000000" });
    const s = phaseEventsQuery({ db: "ab_t", orgId: "o'" }, ["r1", "r2"], "2026-11-24 09:00:00.000000000", "2026-11-24 10:00:00.000000000");
    expect(s.sql).toContain("phase IN ('sensor', 'challenge', 'beacon')");
    expect(s.sql).toContain("request_id IN {ids:Array(String)}");
    expect(s.sql).not.toContain("o'");
    expect(s.params.ids).toEqual(["r1", "r2"]);
  });

  it("plans the read path: rollup window ends at least 60 s before now, edges stay raw", () => {
    const sc = { ...scope(24 * 5), now: new Date("2026-11-24T10:30:30Z") };
    const p = planScope(sc);
    expect(p.mid?.b.toISOString()).toBe("2026-11-24T10:00:00.000Z");
    expect(p.raw).toHaveLength(2);
    const early = planScope({ ...sc, now: new Date("2026-11-24T10:30:30Z"), to: new Date("2026-11-24T10:00:30Z"), from: new Date("2026-11-20T10:00:30Z") });
    expect(early.mid?.b.toISOString()).toBe("2026-11-24T10:00:00.000Z");
    const justAfterHour = planScope({ ...sc, now: new Date("2026-11-24T11:00:20Z"), to: new Date("2026-11-24T11:00:20Z"), from: new Date("2026-11-20T10:00:30Z") });
    expect(justAfterHour.mid?.b.toISOString()).toBe("2026-11-24T10:00:00.000Z");
    expect(planScope({ ...sc, path: "raw" }).mid).toBeUndefined();
  });
});

describe("helpers", () => {
  it("gap-fills missing buckets", () => {
    const from = new Date("2026-11-24T10:00:00Z");
    const to = new Date("2026-11-24T13:00:00Z");
    const rows = [{ t: from.getTime() / 1000 + 3600, total: 5 }];
    const out = gapFill(rows, from, to, "hour", (t) => ({ t, total: 0 }));
    expect(out.map((r) => r.total)).toEqual([0, 5, 0]);
  });

  it("round-trips cursors and rejects garbage", () => {
    const c = encodeCursor("2026-11-24 10:00:00.123456789", "0192e000-0000-7000-8000-000000000000");
    expect(decodeCursor(c)).toEqual({ ts: "2026-11-24 10:00:00.123456789", id: "0192e000-0000-7000-8000-000000000000" });
    expect(decodeCursor("garbage")).toBeUndefined();
  });

  it("validates ranges", () => {
    expect(overviewQuerySchema.safeParse({ from: "2026-11-24T00:00:00Z", to: "2026-11-23T00:00:00Z" }).success).toBe(false);
    expect(overviewQuerySchema.safeParse({}).success).toBe(true);
    expect(timeseriesQuerySchema.safeParse({ interval: "minute", from: "2026-01-01T00:00:00Z", to: "2026-06-01T00:00:00Z" }).success).toBe(false);
    expect(timeseriesQuerySchema.safeParse({ interval: "week" }).success).toBe(false);
    expect(decisionsQuerySchema.parse({}).limit).toBe(50);
    expect(decisionsQuerySchema.safeParse({ limit: "500" }).success).toBe(false);
  });
});

describe("csv export", () => {
  it("escapes quotes, commas, newlines and formulas", () => {
    expect(csvCell("slug", 'a,"b"')).toBe('"a,""b"""');
    expect(csvCell("slug", "line\nbreak")).toBe('"line\nbreak"');
    expect(csvCell("slug", "=1+1")).toBe("'=1+1");
    expect(csvCell("log_odds", -2.5)).toBe("-2.5");
    expect(csvCell("degraded", ["a", "b"])).toBe("a|b");
    expect(csvCell("signals", [{ id: "x" }])).toBe('"[{""id"":""x""}]"');
  });
  it("header and rows have the documented columns", () => {
    expect(csvHeader().trim().split(",")).toEqual([...CSV_COLUMNS]);
    expect(csvRow({ event_id: "e" }).split(",")).toHaveLength(CSV_COLUMNS.length);
  });
});
