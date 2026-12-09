import { describe, expect, it } from "vitest";
import { attribute } from "../src/attribution.js";
import type { DevDecision, OutcomeHit } from "../src/types.js";

const run = "r1";
const caseId = "c1";
const hit = (kind: "dest" | "decoy"): OutcomeHit => ({ kind, run, caseId, ts: 1 });
const dec = (action: string, extra: Partial<DevDecision> = {}): DevDecision => ({
  requestId: "x", ts: "2026-01-01T00:00:00.000Z", slug: "s", action, risk: 50, signals: [{ id: "l1.asn.datacenter", points: 3 }], ...extra,
});

describe("attribute", () => {
  it("uses the redirect Location when no hit was recorded", () => {
    const a = attribute({ result: { status: 302, location: `http://localhost:7070/decoy/${run}/${caseId}` }, hits: [], decisions: [dec("DECEIVE")], runId: run, caseId });
    expect(a.endpoint).toBe("decoy");
    expect(a.bucket).toBe("DECEIVE");
    expect(a.signals[0]?.id).toBe("l1.asn.datacenter");
  });

  it("prefers outcome-server hits over HTTP data", () => {
    const a = attribute({ result: { status: 200 }, hits: [hit("dest")], decisions: [dec("ALLOW")], runId: run, caseId });
    expect(a.endpoint).toBe("dest");
    expect(a.bucket).toBe("ALLOW");
  });

  it("CHALLENGE followed by a dest hit is passed", () => {
    const a = attribute({ result: { status: 200, bodyHead: '<body data-ab-challenge="invisible">' }, hits: [hit("dest")], decisions: [dec("CHALLENGE")], runId: run, caseId });
    expect(a.bucket).toBe("CHALLENGE_PASSED");
  });

  it("CHALLENGE without a hit is stuck", () => {
    const a = attribute({ result: { status: 200, bodyHead: '<body data-ab-challenge="invisible">' }, hits: [], decisions: [dec("CHALLENGE")], runId: run, caseId });
    expect(a.endpoint).toBe("challenge");
    expect(a.bucket).toBe("CHALLENGE_STUCK");
  });

  it("ignores hits from other cases or runs", () => {
    const other: OutcomeHit = { kind: "dest", run: "zzz", caseId, ts: 1 };
    const a = attribute({ result: { status: 403 }, hits: [other], decisions: [dec("BLOCK")], runId: run, caseId });
    expect(a.endpoint).toBe("block");
    expect(a.bucket).toBe("BLOCK");
  });

  it("derives the action from HTTP when decisions are unavailable", () => {
    const loc = `http://localhost:7070/dest/${run}/${caseId}`;
    expect(attribute({ result: { status: 302, location: loc }, hits: [], decisions: [], runId: run, caseId }).bucket).toBe("ALLOW");
    expect(attribute({ result: { status: 200, bodyHead: 'data-ab-challenge="invisible"' }, hits: [hit("dest")], decisions: [], runId: run, caseId }).bucket).toBe("CHALLENGE_PASSED");
    expect(attribute({ result: { error: "boom" }, hits: [], decisions: [], runId: run, caseId }).bucket).toBe("ERROR");
  });

  it("uses the earliest decision and flags interactive challenges", () => {
    const a = attribute({
      result: { status: 200 }, hits: [], runId: run, caseId,
      decisions: [dec("ALLOW", { ts: "2026-01-01T00:00:02.000Z" }), dec("CHALLENGE", { ts: "2026-01-01T00:00:01.000Z", challengeType: "interactive" })],
    });
    expect(a.action).toBe("CHALLENGE");
    expect(a.interactiveChallenge).toBe(true);
  });

  it("maps WHITELIST", () => {
    expect(attribute({ result: { status: 302 }, hits: [hit("dest")], decisions: [dec("WHITELIST")], runId: run, caseId }).bucket).toBe("WHITELIST");
  });
});

describe("attribute (M2 two-phase)", () => {
  const SENSOR_HTML = '<!doctype html><script nonce="n">window.__abs={t:"x"}</script><script src="/__ab/s/b1a2c3.js" integrity="sha384-x"></script>';
  const req = (extra: Partial<DevDecision> = {}): DevDecision => dec("ALLOW", { ts: "2026-01-01T00:00:00.000Z", outcome: "sensor", signals: [{ id: "l1.asn.residential", points: -1.5 }], ...extra });
  const sens = (action: string, extra: Partial<DevDecision> = {}): DevDecision => dec(action, { ts: "2026-01-01T00:00:00.300Z", phase: "sensor", signals: [{ id: "l1.asn.residential", points: -1.5 }, { id: "l3.auto.webdriver", points: 6 }], ...extra });

  it("recognises the sensor page only by a script under /__ab/s/", async () => {
    const { looksLikeSensorPage } = await import("../src/attribution.js");
    expect(looksLikeSensorPage(SENSOR_HTML)).toBe(true);
    expect(looksLikeSensorPage('<noscript><a href="/__ab/s/nojs?t=1">go</a></noscript>')).toBe(false);
    expect(looksLikeSensorPage('<script src="/other.js"></script>')).toBe(false);
    expect(looksLikeSensorPage('<body data-ab-challenge="invisible">')).toBe(false);
    expect(looksLikeSensorPage(undefined)).toBe(false);
  });

  it("sensor page then decoy hit: outcome decoy, caught in the sensor phase by L3", () => {
    const a = attribute({ result: { status: 200, bodyHead: SENSOR_HTML }, hits: [hit("decoy")], decisions: [req(), sens("DECEIVE")], runId: run, caseId });
    expect(a.outcome).toBe("decoy");
    expect(a.sensorPage).toBe(true);
    expect(a.bucket).toBe("DECEIVE");
    expect(a.layer?.phase).toBe("sensor");
    expect(a.layer?.decisive).toBe("L3");
    expect(a.layer?.sensorLayers).toEqual(["L3"]);
    expect(a.layer?.top[0]).toBe("l3.auto.webdriver");
    expect(a.signals.map((s) => s.id)).toContain("l3.auto.webdriver");
  });

  it("sensor page then destination hit: destination, round trip from the request-phase timestamp", () => {
    const t0 = Date.parse("2026-01-01T00:00:00.000Z");
    const a = attribute({ result: { status: 200, bodyHead: SENSOR_HTML }, hits: [{ kind: "dest", run, caseId, ts: t0 + 240 }], decisions: [req(), sens("ALLOW", { signals: [] })], runId: run, caseId });
    expect(a.outcome).toBe("destination");
    expect(a.bucket).toBe("SENSOR_PASSED");
    expect(a.roundTripMs).toBe(240);
    const b = attribute({ result: { status: 200, bodyHead: SENSOR_HTML, sensorPageAt: t0 + 100 }, hits: [{ kind: "dest", run, caseId, ts: t0 + 240 }], decisions: [req()], runId: run, caseId });
    expect(b.roundTripMs).toBe(140);
  });

  it("sensor page without any hit is stuck_sensor (also from decisions alone)", () => {
    expect(attribute({ result: { status: 200, bodyHead: SENSOR_HTML }, hits: [], decisions: [req()], runId: run, caseId }).outcome).toBe("stuck_sensor");
    const a = attribute({ result: {}, hits: [], decisions: [req()], runId: run, caseId });
    expect(a.outcome).toBe("stuck_sensor");
    expect(a.bucket).toBe("SENSOR_STUCK");
    expect(a.layer?.phase).toBe("none");
  });

  it("M1 token page without hit is stuck_challenge; targeted hit is targeted", () => {
    expect(attribute({ result: { status: 200, bodyHead: '<body data-ab-challenge="invisible">' }, hits: [], decisions: [dec("CHALLENGE")], runId: run, caseId }).outcome).toBe("stuck_challenge");
    const loc = `https://x/targeted/${run}/${caseId}`;
    expect(attribute({ result: { status: 302, location: loc }, hits: [], decisions: [dec("ALLOW")], runId: run, caseId }).outcome).toBe("targeted");
    expect(attribute({ result: { status: 302 }, hits: [{ kind: "targeted", run, caseId, ts: 1 }], decisions: [dec("ALLOW")], runId: run, caseId }).outcome).toBe("targeted");
  });

  it("403 is block; a slow 403 or outcome=tarpit is tarpit; nothing at all is error", () => {
    expect(attribute({ result: { status: 403, responseMs: 20 }, hits: [], decisions: [dec("BLOCK")], runId: run, caseId }).outcome).toBe("block");
    expect(attribute({ result: { status: 403, responseMs: 1600 }, hits: [], decisions: [dec("BLOCK")], runId: run, caseId }).outcome).toBe("tarpit");
    expect(attribute({ result: { status: 403 }, hits: [], decisions: [dec("BLOCK", { outcome: "tarpit" })], runId: run, caseId }).outcome).toBe("tarpit");
    const e = attribute({ result: { error: "boom" }, hits: [], decisions: [], runId: run, caseId });
    expect(e.outcome).toBe("error");
    expect(e.bucket).toBe("ERROR");
  });

  it("phase-1 bot decision is attributed to the request phase", () => {
    const a = attribute({ result: { status: 302, location: `http://x/decoy/${run}/${caseId}` }, hits: [], decisions: [dec("DECEIVE", { signals: [{ id: "l2.ua.automation_tool", points: 6 }] })], runId: run, caseId });
    expect(a.layer?.phase).toBe("request");
    expect(a.layer?.decisive).toBe("L2");
  });
});
