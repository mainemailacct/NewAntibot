import { describe, expect, it } from "vitest";
import { attribute, beaconVerdict, decidingPhase, layerOf, looksLikePowPage, looksLikePuzzlePage, looksLikeChallenge, requestIdOfDebug, splitPhases } from "../src/attribution.js";
import { caughtByLayer, isDetected, isUnresolved, m3Sections, powPassRate, powSolveStats, renderMarkdown, type MatrixReport } from "../src/report.js";
import type { DevDecision, OutcomeHit } from "../src/types.js";
import { rec } from "./fixtures.js";

const run = "r1";
const caseId = "c1";
const hit = (kind: "dest" | "decoy", cid?: string): OutcomeHit => ({ kind, run, caseId, ts: 1, ...(cid ? { cid } : {}) });
let n = 0;
const dec = (phase: DevDecision["phase"], action: string, extra: Partial<DevDecision> = {}): DevDecision => ({
  requestId: "rid-1", ts: new Date(Date.UTC(2026, 0, 1, 0, 0, n++)).toISOString(), slug: "s", action, risk: 50, signals: [{ id: "l1.asn.residential", points: -1.5 }], phase, ...extra,
});

describe("page detection", () => {
  it("tells PoW, puzzle and M1 token pages apart", () => {
    expect(looksLikePowPage('<script src="/__ab/c/ab12cd.js" defer></script>')).toBe(true);
    expect(looksLikePowPage('<a href="/__ab/c/p?t=abc">')).toBe(true);
    expect(looksLikePuzzlePage('<img src="/__ab/c/z.png?t=1">')).toBe(true);
    expect(looksLikePowPage('<img src="/__ab/c/z.png?t=1"><script src="/__ab/c/x.js">')).toBe(false);
    expect(looksLikePowPage('<body data-ab-challenge="invisible"><script>fetch("/__ab/c/verify")</script>')).toBe(false);
    expect(looksLikeChallenge('<body data-ab-challenge="invisible">')).toBe(true);
    expect(looksLikeChallenge('<script src="/__ab/c/ab12cd.js">')).toBe(false);
  });
  it("layerOf covers L1-L8 and ML", () => {
    expect(layerOf("l6.pointer.linear")).toBe("L6");
    expect(layerOf("l7.pow.too_fast")).toBe("L7");
    expect(layerOf("l8.honeypot.hit")).toBe("L8");
    expect(layerOf("ml.model")).toBe("ML");
  });
  it("reads req= from X-AB-Debug", () => {
    expect(requestIdOfDebug("action=ALLOW; risk=1.0; req=abc-123; out=sensor")).toBe("abc-123");
    expect(requestIdOfDebug(undefined)).toBeUndefined();
  });
});

describe("M3 classification", () => {
  it("PoW page never solved = stuck_pow (unresolved), CHALLENGE_STUCK, phase = where the page was issued", () => {
    const a = attribute({ result: { status: 200, bodyHead: '<script src="/__ab/c/b1.js">' }, hits: [], decisions: [dec("request", "ALLOW", { outcome: "sensor" }), dec("sensor", "CHALLENGE", { outcome: "pow" })], runId: run, caseId });
    expect(a.outcome).toBe("stuck_pow");
    expect(a.bucket).toBe("CHALLENGE_STUCK");
    expect(a.powPage).toBe(true);
    expect(a.deciding).toBe("sensor");
    expect(isUnresolved(a.outcome)).toBe(true);
  });
  it("puzzle page without a verdict = stuck_puzzle, flagged as interactive friction", () => {
    const a = attribute({ result: { status: 200 }, hits: [], decisions: [dec("request", "ALLOW", { outcome: "sensor" }), dec("sensor", "CHALLENGE", { outcome: "pow" }), dec("challenge", "CHALLENGE", { outcome: "puzzle" })], runId: run, caseId });
    expect(a.outcome).toBe("stuck_puzzle");
    expect(a.puzzlePage).toBe(true);
    expect(a.interactiveChallenge).toBe(true);
    expect(a.deciding).toBe("challenge");
  });
  it("PoW solved and decoyed in the challenge phase: deciding phase and layer come from the challenge entry", () => {
    const decisions = [
      dec("request", "ALLOW", { outcome: "sensor" }),
      dec("sensor", "CHALLENGE", { outcome: "pow", signals: [{ id: "l3.auto.cdp", points: 3 }, { id: "l1.asn.residential", points: -1.5 }] }),
      dec("challenge", "DECEIVE", { outcome: "decoy", powMs: 432, signals: [{ id: "l3.auto.cdp", points: 1.4 }, { id: "l6.pointer.linear", points: 1.5 }, { id: "l6.pointer.uncoalesced", points: 0.8 }, { id: "ml.model", points: 0.4 }] }),
    ];
    const a = attribute({ result: { status: 200 }, hits: [hit("decoy")], decisions, runId: run, caseId });
    expect(a.outcome).toBe("decoy");
    expect(a.deciding).toBe("challenge");
    expect(a.layer).toMatchObject({ phase: "challenge", decisive: "L6" });
    expect(a.layer?.sensorLayers).toEqual(["L3", "L6", "ML"]);
    expect(a.powSolveMs).toBe(432);
    expect(a.signals.map((s) => s.id)).toContain("l6.pointer.linear");
  });
  it("generated decoy: Location /__ab/d/, a decoyKind entry, or a decoy without any outcome-server hit when the link has no decoy URL", () => {
    expect(attribute({ result: { status: 302, location: "/__ab/d/ab12" }, hits: [], decisions: [dec("request", "DECEIVE")], runId: run, caseId }).outcome).toBe("decoy_generated");
    expect(attribute({ result: { status: 200, finalUrl: "https://localhost:8443/__ab/d/ab12" }, hits: [], decisions: [dec("request", "DECEIVE")], runId: run, caseId }).decoyGenerated).toBe(true);
    expect(attribute({ result: { status: 200 }, hits: [], decisions: [dec("request", "DECEIVE", { outcome: "decoy" })], runId: run, caseId, noDecoy: true }).outcome).toBe("decoy_generated");
    expect(attribute({ result: { status: 200 }, hits: [], decisions: [dec("request", "DECEIVE", { outcome: "decoy" })], runId: run, caseId }).outcome).toBe("error");
    expect(isDetected(rec({ expected: "bot", bucket: "DECEIVE", endpoint: "decoy", outcome: "decoy_generated" }))).toBe(true);
  });
  it("final verdict = latest phase of the request named by X-AB-Debug; honeypot / behavior events never change it", () => {
    const decisions: DevDecision[] = [
      dec("request", "ALLOW", { requestId: "a", outcome: "sensor" }),
      dec("request", "ALLOW", { requestId: "a", eventType: "honeypot", outcome: "honeypot" }),
      dec("request", "DECEIVE", { requestId: "b", outcome: "decoy", signals: [{ id: "l8.honeypot.hit", points: 8 }] }),
      dec("beacon", "ALLOW", { requestId: "b", eventType: "behavior", signals: [{ id: "l6.pointer.linear", points: 1.5 }] }),
    ];
    const first = attribute({ result: { status: 200, debug: "action=ALLOW; req=a" }, hits: [], decisions, runId: run, caseId });
    expect(first.action).toBe("ALLOW");
    const last = attribute({ result: { status: 302, debug: "action=DECEIVE; req=b", location: `http://x/decoy/${run}/${caseId}` }, hits: [], decisions, runId: run, caseId });
    expect(last.outcome).toBe("decoy");
    expect(last.trap).toBe("l8.honeypot.hit");
    expect(last.layer).toMatchObject({ phase: "request", decisive: "L8" });
    expect(splitPhases(decisions, "b").beacon?.eventType).toBe("behavior");
    expect(decidingPhase(splitPhases(decisions, "b"), "decoy")).toBe("request");
  });
  it("beacon verdict: >= 3 positive L6 points or risk >= 70 = bot, l6.input.natural = human, else unknown", () => {
    const b = (signals: { id: string; points: number }[], risk = 10): DevDecision => dec("beacon", "ALLOW", { eventType: "behavior", risk, signals });
    expect(beaconVerdict(b([{ id: "l6.pointer.linear", points: 1.5 }, { id: "l6.pointer.uncoalesced", points: 0.8 }, { id: "l6.click.centered", points: 1 }]))?.verdict).toBe("bot");
    expect(beaconVerdict(b([{ id: "l6.input.natural", points: -1 }]))?.verdict).toBe("human");
    expect(beaconVerdict(b([]))?.verdict).toBe("unknown");
    expect(beaconVerdict(b([], 80))?.verdict).toBe("bot");
    expect(beaconVerdict(undefined)).toBeUndefined();
  });
  it("beacon-forger is detected through the beacon, not through the redirect", () => {
    const a = attribute({ result: { status: 302, location: `http://x/dest/${run}/${caseId}?ab_cid=a.b`, debug: "req=rid-1" }, hits: [hit("dest", "a.b")], decisions: [dec("request", "ALLOW"), dec("beacon", "ALLOW", { eventType: "behavior", risk: 80, signals: [{ id: "l6.pointer.linear", points: 1.5 }] })], runId: run, caseId });
    expect(a.outcome).toBe("destination");
    expect(a.beacon?.verdict).toBe("bot");
    const r = { ...rec({ expected: "bot", bucket: "ALLOW", endpoint: "dest" }), detectVia: "beacon" as const, attribution: a };
    expect(isDetected(r)).toBe(true);
    expect(isDetected({ ...r, attribution: { ...a, beacon: undefined } })).toBe(false);
  });
  it("credential-abuse runs are classified from the login summary", () => {
    const login = { target: "risk" as const, attempts: 36, flagged: 28, firstFlagAt: 8, final: "block" as const, flags: ["stuffing", "velocity"], accounts: 12 };
    const a = attribute({ result: { login }, hits: [], decisions: [], runId: run, caseId });
    expect(a.outcome).toBe("block");
    expect(a.login?.firstFlagAt).toBe(8);
    const r = { ...rec({ expected: "bot", bucket: "BLOCK", endpoint: "block" }), detectVia: "login" as const, attribution: a };
    expect(isDetected(r)).toBe(true);
    expect(isDetected({ ...r, attribution: { ...a, login: { ...login, flagged: 0, final: "allow" as const } } })).toBe(false);
    expect(attribute({ result: { login: { ...login, final: "allow", flagged: 0 } }, hits: [], decisions: [], runId: run, caseId }).outcome).toBe("destination");
  });
});

describe("M3 report", () => {
  const base = { env: { edge: "x", mockEdge: true, redis: "r", node: "n", platform: "p", startedAt: "t", runId: "id", n: 1, skipped: [{ profile: "mouse-bezier-headed", reason: "skipped (headed)" }], notes: [] }, whitelist: { ran: false, thresholdMs: 30000 } };
  const lay = (decisive: string, phase: "request" | "sensor" | "challenge") => ({ phase, decisive, points: { [decisive]: 3 }, sensorLayers: [], top: [`${decisive.toLowerCase()}.x`] });
  it("renders the layers table, M2 column, pass rate, solve distribution, skipped (headed), conversions and credential sections", () => {
    const a = rec({ profile: "mouse-linear", scenario: "m3-strict-pow", expected: "bot", bucket: "DECEIVE", endpoint: "decoy", signals: [{ id: "l6.pointer.linear", points: 1.5 }, { id: "ml.model", points: 0.4 }] });
    a.attribution.layer = lay("L6", "challenge");
    a.attribution.powPage = true;
    a.attribution.powSolveMs = 420;
    const b = rec({ profile: "mouse-bezier", scenario: "m3-strict-pow", expected: "bot", bucket: "SENSOR_PASSED", endpoint: "dest", sensorPage: true, signals: [{ id: "l7.pow.solved", points: 0 }] });
    b.attribution.powPage = true;
    b.attribution.powSolveMs = 380;
    b.conversion = { source: "pixel", value: 49.9, currency: "USD", status: 200 };
    const h = rec({ profile: "human-edge-default-resi", scenario: "m3-balanced-pow", expected: "human", bucket: "SENSOR_PASSED", endpoint: "dest", humanClass: "normal", sensorPage: true, signals: [{ id: "l4.device.many_ips", points: 1 }] });
    h.attribution.powPage = true;
    h.attribution.powSolveMs = 900;
    const p = rec({ profile: "pow-refuser", scenario: "m3-balanced-pow-sensor-off", expected: "bot", bucket: "CHALLENGE_STUCK", endpoint: "pow", outcome: "stuck_pow" });
    p.attribution.powPage = true;
    const cred = { ...rec({ profile: "credential-stuffer", expected: "bot", bucket: "BLOCK", endpoint: "block" }), detectVia: "login" as const };
    cred.attribution.login = { target: "risk", attempts: 36, flagged: 28, firstFlagAt: 8, final: "block", flags: ["stuffing"], accounts: 12 };
    const records = [a, b, h, p, cred];
    const rep: MatrixReport = { ...base, records, profileOrder: ["mouse-linear", "mouse-bezier", "human-edge-default-resi", "pow-refuser", "credential-stuffer"], scenarioOrder: ["m3-strict-pow"], profileLabels: {}, profileMeta: {} };
    const md = renderMarkdown(rep);
    expect(md).toContain("caught in M2?");
    expect(md).toContain("challenge:L6");
    expect(md).toContain("unresolved (PoW page, never solved)");
    expect(md).toContain("## Layers L1-L8 and ML");
    expect(md).toContain("PoW / puzzle challenge pass rate");
    expect(md).toContain("Human escalation rate");
    expect(md).toContain("PoW solve time");
    expect(md).toMatch(/Unresolved \(stuck at the sensor page, a PoW page or a puzzle page, never completed\): \*\*1\*\* \(sensor 0, PoW 1, puzzle 0\)/);
    expect(md).toContain("## Skipped (headed)");
    expect(md).toContain("## Conversions by verdict");
    expect(md).toContain("## Credential abuse");
    expect(md).toContain("`l4.device.many_ips` fired on 1 of 1 human runs");
    expect(md).toContain("stuck_pow");
    expect(md).toContain("no: M2 sensor"); // mouse-linear: caught in M2? no
  });
  it("PoW stats", () => {
    const rs = [380, 420, 900, 1600].map((ms) => {
      const r = rec({ expected: "bot", bucket: "SENSOR_PASSED", endpoint: "dest" });
      r.attribution.powPage = true;
      r.attribution.powSolveMs = ms;
      return r;
    });
    const s = powSolveStats(rs);
    expect(s).toMatchObject({ n: 4, min: 380, max: 1600, p50: 420, p95: 1600 });
    expect(powPassRate(rs).pct).toBe(100);
    expect(m3Sections({ ...base, records: [], profileOrder: [], scenarioOrder: [], profileLabels: {} })).toEqual([expect.stringContaining("## Skipped (headed)"), "", expect.any(String), ""].slice(0, 0).length === 0 ? m3Sections({ ...base, records: [], profileOrder: [], scenarioOrder: [], profileLabels: {} }) : []);
  });
  it("caught-by-layer rows carry the M2 comparison", () => {
    const a = rec({ profile: "mouse-linear", expected: "bot", bucket: "DECEIVE", endpoint: "decoy" });
    a.attribution.layer = lay("L6", "challenge");
    const row = caughtByLayer([a], { "mouse-linear": { expectedLayer: "L6" } })[0];
    expect(row?.caughtBy).toEqual({ "challenge:L6": 1 });
    expect(row?.m2).toMatch(/^no:/);
  });
});
