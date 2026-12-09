import { describe, expect, it } from "vitest";
import type { LinkConfig } from "@antibot/contracts";
import { startMockEdge } from "../src/mock-edge.js";
import { canonicalJson, decoyPage, honeypotAnchors, scoreL6, vmToken } from "../src/mock-m3.js";
import { forgedBeacon } from "../src/clients/m3bots.js";
import { simulateConversion } from "../src/runner.js";
import { insecureGet } from "../src/http-util.js";

const REDIS = process.env["AB_TEST_REDIS_URL"] ?? "redis://localhost:6379/11";

describe("L6 scoring (toy 16.2 / 16.9)", () => {
  const human = { pointer: { n: 40, straightness: 0.8, speedCv: 0.6, coalesced: 3.2, teleports: 0 }, clicks: { n: 1, centerDist: [0.3] }, events: { n: 50, trusted: 50, untrusted: 0 } };
  it("a human-like aggregate earns the trust signal only", () => {
    expect(scoreL6(human, "challenge").map((s) => s.id)).toEqual(["l6.input.natural"]);
  });
  it("absence of input is never suspicious", () => {
    expect(scoreL6(undefined, "challenge")).toEqual([]);
    expect(scoreL6({ events: { n: 0 }, pointer: { n: 0 } }, "challenge")).toEqual([]);
    expect(scoreL6({ pointer: { n: 3, straightness: 1, coalesced: 1 } }, "challenge")).toEqual([]);
  });
  it("robotic aggregates fire linear / uncoalesced / centred / untrusted; untrusted is ignored in the beacon phase; drag only in the puzzle", () => {
    const bot = { pointer: { n: 38, straightness: 1, speedCv: 0.01, coalesced: 1 }, clicks: { n: 1, centerDist: [0] }, events: { untrusted: 4 }, drag: { n: 20, straightness: 1, speedCv: 0.02 } };
    expect(scoreL6(bot, "challenge").map((s) => s.id).sort()).toEqual(["l6.click.centered", "l6.events.untrusted", "l6.pointer.linear", "l6.pointer.uncoalesced"]);
    expect(scoreL6(bot, "beacon").map((s) => s.id)).not.toContain("l6.events.untrusted");
    expect(scoreL6(bot, "puzzle").map((s) => s.id)).toContain("l6.drag.robotic");
    expect(scoreL6(bot, "challenge").map((s) => s.id)).not.toContain("l6.drag.robotic");
  });
  it("no single L6 signal crosses the balanced Bot threshold on its own (guardrail)", () => {
    for (const s of scoreL6({ pointer: { n: 38, straightness: 1, speedCv: 0.01, coalesced: 1 }, events: { untrusted: 1 } }, "challenge")) {
      const risk = 100 / (1 + Math.exp(-(-3 + s.points)));
      expect(risk, s.id).toBeLessThan(80);
    }
  });
});

describe("mock helpers", () => {
  it("canonical JSON sorts keys and drops undefined; the VM token depends on tid, variant, salt and payload (minus vm)", () => {
    expect(canonicalJson({ b: 1, a: [2, { d: undefined, c: 3 }] })).toBe('{"a":[2,{"c":3}],"b":1}');
    const p = { x: 1, y: { z: 2 } };
    const t = vmToken("tid", 3, "salt", p);
    expect(t).toHaveLength(22);
    expect(vmToken("tid", 3, "salt", { ...p, vm: { var: 3, tok: "ignored" } })).toBe(t);
    expect(vmToken("tid2", 3, "salt", p)).not.toBe(t);
    expect(vmToken("tid", 4, "salt", p)).not.toBe(t);
    expect(vmToken("tid", 3, "other", p)).not.toBe(t);
    expect(vmToken("tid", 3, "salt", { ...p, x: 2 })).not.toBe(t);
  });
  it("honeypot anchors are hidden, aria-hidden, untabbable and nofollow", () => {
    const a = honeypotAnchors("tok");
    expect(a.match(/<a /g)).toHaveLength(2);
    expect(a).toContain('href="/__ab/hp/tok"');
    for (const part of a.split("</a>").filter(Boolean)) expect(part).toMatch(/hidden aria-hidden="true" tabindex="-1" rel="nofollow"/);
  });
  it("generated decoy: deterministic, noindex, no external resources, internal maze links", () => {
    const a = decoyPage("seed1");
    expect(decoyPage("seed1")).toBe(a);
    expect(decoyPage("seed2")).not.toBe(a);
    expect(a).toContain('name="robots" content="noindex"');
    expect(a).not.toMatch(/(src|href)="https?:/);
    expect(a.match(/href="\/__ab\/d\/[0-9a-f]+"/g)?.length).toBeGreaterThanOrEqual(5);
  });
});

describe("mock edge M3 routes (real HTTP server, Redis DB 11)", () => {
  const cfg = (over: Record<string, unknown> = {}): LinkConfig =>
    ({ v: 1, id: "lid-1", orgId: "org-1", host: "_default", slug: "t-slug", destinationUrl: "http://localhost:7070/dest/r/t-slug", status: "active", protection: { mode: "balanced", challengeType: "pow" }, tracking: { clickId: true, clickIdParam: "ab_cid", beacon: true }, ...over }) as unknown as LinkConfig;

  it("click id -> beacon (one per cid, Origin must equal the destination host, 204 always) -> post-hoc behavior event; pixel and postback conversions", async () => {
    const edge = await startMockEdge({ redisUrl: REDIS, port: 0, m3: { apiKey: "k1" } });
    try {
      const link = cfg();
      const url = new URL(edge.m3.decorate(link.destinationUrl, link, "rid-1", { did: "dev" }));
      const cid = url.searchParams.get("ab_cid") as string;
      expect(cid).toMatch(/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{16}$/);
      const post = async (body: string, origin: string | undefined): Promise<number> => {
        const { request } = await import("node:https");
        return new Promise((res, rej) => {
          const r = request(`${edge.url}/__ab/b/collect`, { method: "POST", rejectUnauthorized: false, headers: { "content-type": "text/plain", ...(origin ? { origin } : {}) } }, (resp) => {
            resp.resume();
            resp.on("end", () => res(resp.statusCode ?? 0));
          });
          r.on("error", rej);
          r.end(body);
        });
      };
      expect(await post(forgedBeacon(cid), "http://evil.example")).toBe(204); // wrong origin: ignored, still 204
      expect(edge.decisions.filter((d) => d.phase === "beacon")).toHaveLength(0);
      expect(await post(forgedBeacon(cid), "http://localhost:7070")).toBe(204);
      expect(await post(forgedBeacon(cid), "http://localhost:7070")).toBe(204); // replay
      expect(await post(forgedBeacon(`${cid.slice(0, -1)}${cid.endsWith("A") ? "B" : "A"}`), "http://localhost:7070")).toBe(204); // forged cid
      expect(await post("not json", undefined)).toBe(204);
      const beacons = edge.decisions.filter((d) => d.phase === "beacon");
      expect(beacons).toHaveLength(1);
      expect(beacons[0]).toMatchObject({ eventType: "behavior", requestId: "rid-1", action: "ALLOW" });
      expect(beacons[0]?.signals.map((s) => s.id)).toEqual(expect.arrayContaining(["l6.pointer.linear", "l6.pointer.uncoalesced", "l6.click.centered"]));

      // conversions: pixel (200 always) and server postback (202, API key, idempotent)
      const px = await simulateConversion({ edgeBase: edge.url, hit: { kind: "dest", run: "r", caseId: "c", ts: 1, cid }, expected: "human", iteration: 0, idx: 0, slug: "s0" });
      expect(px).toMatchObject({ source: "pixel", status: 200 });
      const pb = await simulateConversion({ edgeBase: edge.url, api: { base: edge.url, key: "k1" }, hit: { kind: "dest", run: "r", caseId: "c", ts: 1, cid }, expected: "human", iteration: 0, idx: 1, slug: "s1" });
      expect(pb).toMatchObject({ source: "postback", status: 202 });
      const bad = await simulateConversion({ edgeBase: edge.url, api: { base: edge.url, key: "wrong" }, hit: { kind: "dest", run: "r", caseId: "c", ts: 1, cid }, expected: "human", iteration: 0, idx: 1, slug: "s2" });
      expect(bad?.status).toBe(401);
      expect(edge.m3.conversions.map((c) => c.source)).toEqual(["pixel", "postback"]);
      expect(edge.m3.conversions.every((c) => c.requestId === "rid-1" && c.linkId === "lid-1")).toBe(true);
      // bots convert every other run; humans always; no cid = nothing
      expect(await simulateConversion({ edgeBase: edge.url, hit: { kind: "dest", run: "r", caseId: "c", ts: 1, cid }, expected: "bot", iteration: 1, idx: 0, slug: "s3" })).toBeUndefined();
      expect(await simulateConversion({ edgeBase: edge.url, hit: { kind: "dest", run: "r", caseId: "c", ts: 1 }, expected: "human", iteration: 0, idx: 0, slug: "s4" })).toBeUndefined();
      const list = await insecureGet(`${edge.url}/__ab/dev/conversions`);
      expect((JSON.parse(list.body) as unknown[]).length).toBe(2);
    } finally {
      await edge.close();
    }
  });

  it("toy /v1/risk/login: stuffing, spray and velocity flags with an API key", async () => {
    const edge = await startMockEdge({ redisUrl: REDIS, port: 0 });
    try {
      const call = async (body: unknown, key?: string): Promise<{ status: number; json: { flags?: string[]; action?: string; risk?: number } }> => {
        const { request } = await import("node:https");
        return new Promise((res, rej) => {
          const r = request(`${edge.url}/v1/risk/login`, { method: "POST", rejectUnauthorized: false, headers: { "content-type": "application/json", ...(key ? { authorization: `Bearer ${key}` } : {}) } }, (resp) => {
            let t = "";
            resp.on("data", (c) => (t += c));
            resp.on("end", () => res({ status: resp.statusCode ?? 0, json: JSON.parse(t) as never }));
          });
          r.on("error", rej);
          r.end(JSON.stringify(body));
        });
      };
      expect((await call({ username: "a", outcome: "failure" })).status).toBe(401);
      let last = await call({ username: "u0", ip: "198.51.100.9", outcome: "failure", passwordFingerprint: "pw" }, "k");
      expect(last.json).toMatchObject({ action: "allow", flags: [] });
      for (let i = 1; i < 6; i++) last = await call({ username: `u${i}`, ip: `198.51.100.${i}`, outcome: "failure", passwordFingerprint: "pw" }, "k");
      expect(last.json.flags).toContain("spray");
      expect(last.json.action).not.toBe("allow");
      for (let i = 0; i < 12; i++) last = await call({ username: `s${i}`, ip: "203.0.113.5", outcome: "failure", passwordFingerprint: `f${i}` }, "k");
      expect(last.json.flags).toEqual(expect.arrayContaining(["stuffing", "velocity"]));
      expect(last.json.action).toBe("block");
    } finally {
      await edge.close();
    }
  });
});
