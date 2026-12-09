import { describe, expect, it } from "vitest";
import { mergeFeed, parseDecision } from "./liveFeed";
import type { DecisionLogEntry } from "./types";

const mk = (id: string): DecisionLogEntry => ({ event_id: id, event_type: "decision", ts: "2026-11-24T10:00:00Z", request_id: id, link_id: "l", action: "ALLOW", outcome: "destination", risk: 1, category: "", is_human: true, signals: [] });

describe("live feed", () => {
  it("puts newest first, dedupes and caps", () => {
    const merged = mergeFeed([mk("b"), mk("a")], [mk("c"), mk("d"), mk("a")]);
    expect(merged.map((e) => e.event_id)).toEqual(["d", "c", "b", "a"]);
    expect(mergeFeed(merged, [mk("e")], 3).map((e) => e.event_id)).toEqual(["e", "d", "c"]);
  });
  it("groups the two phases of one request into one row (phase 1 -> sensor result)", () => {
    const req: DecisionLogEntry = { ...mk("e1"), request_id: "r1", action: "CHALLENGE", risk: 55, outcome: "sensor", phase: "request", signals: [{ id: "l1.proxy.velocity", layer: 1, score: 1, conf: 1, weight: 1, points: 1 }] };
    const sensor: DecisionLogEntry = {
      ...req,
      event_id: "e2",
      event_type: "challenge_pass",
      phase: "sensor",
      action: "ALLOW",
      risk: 12,
      outcome: "destination",
      signals: [...req.signals, { id: "l3.auto.webdriver", layer: 3, score: 0, conf: 1, weight: 1, points: -1 }],
    };
    const rows = mergeFeed(mergeFeed([mk("x")], [req]), [sensor]);
    expect(rows).toHaveLength(2);
    expect(rows[0]).toMatchObject({ request_id: "r1", action: "ALLOW", request_action: "CHALLENGE", request_risk: 55, phase: "sensor", sensor_event_id: "e2" });
    expect(rows[0]!.sensor_signals?.map((s) => s.id)).toEqual(["l3.auto.webdriver"]);
    // a late duplicate of the request-phase event does not resurrect it
    expect(mergeFeed(rows, [req])).toHaveLength(2);
    expect(mergeFeed(rows, [req])[0]!.action).toBe("ALLOW");
    // both phases arriving in one batch also collapse
    expect(mergeFeed([], [req, sensor])).toHaveLength(1);
  });
  it("a challenge-phase event becomes the final verdict of the row; beacon and honeypot events never do", () => {
    const sig = (id: string, layer: number, points: number) => ({ id, layer, score: 1, conf: 1, weight: points, points });
    const req: DecisionLogEntry = { ...mk("e1"), request_id: "r1", action: "CHALLENGE", risk: 55, outcome: "pow", phase: "request", signals: [sig("l1.proxy.velocity", 1, 1)] };
    const chal: DecisionLogEntry = { ...req, event_id: "e2", event_type: "challenge_fail", phase: "challenge", action: "DECEIVE", risk: 97, outcome: "decoy", pow_ms: 640, signals: [...req.signals, sig("l7.pow.failed", 7, 3)] };
    const beacon: DecisionLogEntry = { ...req, event_id: "e3", event_type: "behavior", phase: "beacon", action: "ALLOW", risk: 4, signals: [] };
    const rows = mergeFeed(mergeFeed([], [req]), [chal]);
    expect(rows[0]).toMatchObject({ event_id: "e1", action: "DECEIVE", request_action: "CHALLENGE", phase: "challenge", challenge_event_id: "e2", pow_ms: 640 });
    expect(rows[0]!.challenge_signals?.map((s) => s.id)).toEqual(["l7.pow.failed"]);
    expect(mergeFeed(rows, [beacon])[0]!.action).toBe("DECEIVE");
    expect(mergeFeed(mergeFeed([], [req]), [{ ...beacon }])[0]!.action).toBe("CHALLENGE");
  });
  it("parses valid payloads and rejects junk", () => {
    expect(parseDecision(JSON.stringify(mk("x")))?.event_id).toBe("x");
    expect(parseDecision("not json")).toBeNull();
    expect(parseDecision("{}")).toBeNull();
  });
});
