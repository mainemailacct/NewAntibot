import { describe, expect, it } from "vitest";
import { buildRows, totalFinals } from "./signalStats";
import type { SignalDef, SignalStat } from "./types";

const stats: SignalStat[] = [
  { signalId: "l1.asn.datacenter", layer: 1, hits: 200, hitRate: 0.2, avgPoints: 2.4, byAction: { BLOCK: 200 }, byPhase: { request: 150, sensor: 50 } },
  { signalId: "l3.auto.webdriver", layer: 3, hits: 50, hitRate: 0.05, avgPoints: 4.5, byAction: { DECEIVE: 50 }, byPhase: { sensor: 50 } },
  { signalId: "l5.tz.geo_mismatch", layer: 5, hits: 100, hitRate: 0.1, avgPoints: 0.8, byAction: { ALLOW: 100 }, byPhase: { sensor: 100 } },
];
const defs: SignalDef[] = [
  { id: "l1.asn.datacenter", layer: 1, defaultWeight: 3, category: "datacenter", description: "Datacenter ASN", veto: "none" },
  { id: "l2.secfetch.missing", layer: 2, defaultWeight: 1, category: "", description: "Sec-Fetch headers missing", veto: "none" },
];

describe("signal stats", () => {
  it("recovers the number of final verdicts from hits and hit rate", () => {
    expect(totalFinals(stats)).toBe(1000);
  });
  it("sorts by hit rate and filters by layer, phase and search", () => {
    const all = buildRows(stats, defs, { layer: "all", phase: "all", query: "", includeSilent: false });
    expect(all.map((r) => r.id)).toEqual(["l1.asn.datacenter", "l5.tz.geo_mismatch", "l3.auto.webdriver"]);
    expect(buildRows(stats, defs, { layer: 3, phase: "all", query: "", includeSilent: false }).map((r) => r.id)).toEqual(["l3.auto.webdriver"]);
    const req = buildRows(stats, defs, { layer: "all", phase: "request", query: "", includeSilent: false });
    expect(req.map((r) => [r.id, r.hits, r.rate])).toEqual([["l1.asn.datacenter", 150, 0.15]]);
    expect(buildRows(stats, defs, { layer: "all", phase: "all", query: "datacenter", includeSilent: false })).toHaveLength(1);
  });
  it("optionally lists catalogue signals that never fired", () => {
    const rows = buildRows(stats, defs, { layer: 2, phase: "all", query: "", includeSilent: true });
    expect(rows).toEqual([expect.objectContaining({ id: "l2.secfetch.missing", hits: 0, rate: 0 })]);
  });
});
