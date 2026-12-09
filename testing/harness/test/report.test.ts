import { describe, expect, it } from "vitest";
import { caughtByLayer, humanClassOf, percentile, sensorRoundTrip, cellStats, challengePassRate, detectionRate, falsePositiveRate, isFalsePositive, renderMarkdown, topSignals, verifiedPassRate, type MatrixReport } from "../src/report.js";
import { rec } from "./fixtures.js";

describe("report math", () => {
  it("detection: bot is detected unless it reached the destination", () => {
    const rs = [
      rec({ expected: "bot", bucket: "DECEIVE", endpoint: "decoy" }),
      rec({ expected: "bot", bucket: "BLOCK", endpoint: "block" }),
      rec({ expected: "bot", bucket: "CHALLENGE_STUCK", endpoint: "challenge" }),
      rec({ expected: "bot", bucket: "CHALLENGE_PASSED", endpoint: "dest" }),
      rec({ expected: "bot", bucket: "ALLOW", endpoint: "dest" }),
      rec({ expected: "bot", bucket: "ERROR", endpoint: "none" }), // excluded
    ];
    const d = detectionRate(rs);
    expect(d.num).toBe(3);
    expect(d.den).toBe(5);
    expect(d.pct).toBeCloseTo(60);
  });

  it("FP definition (M2): anything except destination/targeted, plus interactive challenges", () => {
    expect(isFalsePositive(rec({ expected: "human", bucket: "DECEIVE", endpoint: "decoy" }))).toBe(true);
    expect(isFalsePositive(rec({ expected: "human", bucket: "BLOCK", endpoint: "block" }))).toBe(true);
    expect(isFalsePositive(rec({ expected: "human", bucket: "CHALLENGE_PASSED", endpoint: "dest", interactive: true }))).toBe(true);
    expect(isFalsePositive(rec({ expected: "human", bucket: "CHALLENGE_PASSED", endpoint: "dest" }))).toBe(false);
    expect(isFalsePositive(rec({ expected: "human", bucket: "CHALLENGE_STUCK", endpoint: "challenge" }))).toBe(true);
    expect(isFalsePositive(rec({ expected: "human", bucket: "SENSOR_STUCK", endpoint: "sensor" }))).toBe(true);
    expect(isFalsePositive(rec({ expected: "human", bucket: "SENSOR_PASSED", endpoint: "targeted" }))).toBe(false);
    expect(isFalsePositive(rec({ expected: "human", bucket: "ALLOW", endpoint: "dest" }))).toBe(false);
  });

  it("FP rate counts only humans and excludes errors", () => {
    const rs = [
      rec({ expected: "human", bucket: "ALLOW", endpoint: "dest" }),
      rec({ expected: "human", bucket: "ALLOW", endpoint: "dest" }),
      rec({ expected: "human", bucket: "ALLOW", endpoint: "dest" }),
      rec({ expected: "human", bucket: "DECEIVE", endpoint: "decoy" }),
      rec({ expected: "human", bucket: "ERROR", endpoint: "none" }),
      rec({ expected: "bot", bucket: "DECEIVE", endpoint: "decoy" }),
    ];
    const fp = falsePositiveRate(rs);
    expect(fp.den).toBe(4);
    expect(fp.pct).toBeCloseTo(25);
  });

  it("empty denominators give null", () => {
    expect(detectionRate([]).pct).toBeNull();
    expect(falsePositiveRate([]).pct).toBeNull();
  });

  it("invisible challenge pass rate and verified agents", () => {
    const rs = [
      rec({ expected: "human", bucket: "CHALLENGE_PASSED", endpoint: "dest" }),
      rec({ expected: "human", bucket: "CHALLENGE_PASSED", endpoint: "dest" }),
      rec({ expected: "human", bucket: "CHALLENGE_STUCK", endpoint: "challenge" }),
      rec({ expected: "human", bucket: "ALLOW", endpoint: "dest" }),
      rec({ expected: "verified", bucket: "ALLOW", endpoint: "dest" }),
      rec({ expected: "verified", bucket: "DECEIVE", endpoint: "decoy" }),
    ];
    expect(challengePassRate(rs).pct).toBeCloseTo(66.67, 1);
    expect(verifiedPassRate(rs).pct).toBe(50);
  });

  it("cellStats counts buckets", () => {
    const c = cellStats([rec({ expected: "bot", bucket: "ALLOW", endpoint: "dest" }), rec({ expected: "bot", bucket: "ALLOW", endpoint: "dest" }), rec({ expected: "bot", bucket: "BLOCK", endpoint: "block" })]);
    expect(c.n).toBe(3);
    expect(c.counts.ALLOW).toBe(2);
    expect(c.counts.BLOCK).toBe(1);
  });

  it("topSignals orders by cases fired then points, max 5", () => {
    const mk = (ids: string[]) => rec({ expected: "bot", bucket: "DECEIVE", endpoint: "decoy", signals: ids.map((id) => ({ id, points: 1 })) });
    const rs = [mk(["a", "b", "c"]), mk(["a", "b"]), mk(["a", "d", "e", "f", "g"])];
    const top = topSignals(rs);
    expect(top.map((t) => t.id).slice(0, 2)).toEqual(["a", "b"]);
    expect(top).toHaveLength(5);
  });

  it("renders deterministic markdown with all sections", () => {
    const records = [
      rec({ profile: "curl", expected: "bot", bucket: "DECEIVE", endpoint: "decoy", signals: [{ id: "l2.ua.automation_tool", points: 6 }] }),
      rec({ profile: "edge", expected: "human", bucket: "ALLOW", endpoint: "dest" }),
    ];
    const rep: MatrixReport = {
      env: { edge: "https://localhost:1", mockEdge: true, redis: "r", node: "v", platform: "p", startedAt: "t", runId: "abc", n: 1, skipped: [{ profile: "x", reason: "missing" }], notes: [] },
      records,
      whitelist: { ran: true, propagationMs: 2500, thresholdMs: 30000 },
      profileOrder: ["curl", "edge"],
      scenarioOrder: ["balanced-invisible"],
      profileLabels: { curl: "curl", edge: "Edge" },
    };
    const a = renderMarkdown(rep);
    expect(a).toBe(renderMarkdown(rep));
    expect(a).toContain("Detection rate per bot category");
    expect(a).toContain("2.5 s");
    expect(a).toContain("`x`: missing");
    expect(a).toContain("l2.ua.automation_tool (1)");
  });
});

describe("M2 report sections", () => {
  it("percentile (nearest rank) and sensor round trip over browser runs only", () => {
    expect(percentile([], 50)).toBeUndefined();
    expect(percentile([100, 200, 300, 400], 50)).toBe(200);
    expect(percentile([100, 200, 300, 400], 95)).toBe(400);
    const rs = [
      rec({ expected: "human", bucket: "SENSOR_PASSED", endpoint: "dest", sensorPage: true, rt: 200, browser: true }),
      rec({ expected: "human", bucket: "SENSOR_PASSED", endpoint: "dest", sensorPage: true, rt: 400, browser: true }),
      rec({ expected: "human", bucket: "SENSOR_PASSED", endpoint: "dest", sensorPage: true, rt: 9000, browser: false }),
    ];
    const rt = sensorRoundTrip(rs);
    expect(rt.n).toBe(2);
    expect(rt.p50).toBe(200);
    expect(rt.p95).toBe(400);
  });

  it("human classes: scripted = automation, ip group = probe, explicit class wins", () => {
    expect(humanClassOf(rec({ expected: "human", bucket: "ALLOW", endpoint: "dest", scripted: true }))).toBe("automation");
    expect(humanClassOf(rec({ expected: "human", bucket: "ALLOW", endpoint: "dest", group: "ip" }))).toBe("probe");
    expect(humanClassOf(rec({ expected: "human", bucket: "ALLOW", endpoint: "dest", humanClass: "privacy" }))).toBe("privacy");
  });

  it("caught-by-layer groups detections by phase and decisive layer; stuck sensor = unresolved", () => {
    const withLayer = (phase: "request" | "sensor", decisive: string, profile: string) => {
      const r = rec({ profile, expected: "bot", bucket: "DECEIVE", endpoint: "decoy" });
      r.attribution.layer = { phase, decisive, points: { [decisive]: 6 }, sensorLayers: [], top: ["x.y"] };
      return r;
    };
    const rows = caughtByLayer(
      [withLayer("sensor", "L3", "p1"), withLayer("sensor", "L3", "p1"), withLayer("request", "L1", "p1"), rec({ profile: "p2", expected: "bot", bucket: "SENSOR_STUCK", endpoint: "sensor" })],
      { p1: { expectedLayer: "L3 sensor" } },
    );
    const p1 = rows.find((r) => r.profile === "p1");
    expect(p1?.detected).toBe(3);
    expect(p1?.caughtBy).toEqual({ "sensor:L3": 2, "phase 1:L1": 1 });
    expect(p1?.expectedLayer).toBe("L3 sensor");
    expect(rows.find((r) => r.profile === "p2")?.caughtBy).toEqual({ "unresolved (sensor not run)": 1 });
  });
});
