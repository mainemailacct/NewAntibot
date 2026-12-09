import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { request } from "node:https";
import { describe, expect, it } from "vitest";
import { bezier, linear, replay, rng, stats, synthRecorded, type RecordedTrajectory } from "../src/clients/trajectory.js";
import { decodeTicket, leadingZeroBits, nonceBytes, nonceHex, parsePowPage, powDigest, solvePow, verifyPow } from "../src/clients/pow.js";
import { agentHost, DIRECTORY_PATH, loadDirectoryTls, newAgentKey, privateKeyFromPkcs8, signatureBase, signRequest, startDirectory, thumbprint, verifyRequest } from "../src/clients/webbotauth.js";
import { attemptPlan } from "../src/clients/credential.js";
import { forgedBeacon } from "../src/clients/m3bots.js";
import { forgeVm } from "../src/clients/forge.js";
import { createHash, sign as edSign } from "node:crypto";

describe("trajectories", () => {
  const a = { x: 100, y: 100 };
  const b = { x: 700, y: 400 };
  it("linear is a straight constant-speed line", () => {
    const s = stats(linear(a, b, 600, 30));
    expect(s.straightness).toBeCloseTo(1, 5);
    expect(s.speedCv).toBeLessThan(0.01);
  });
  it("bezier curves, varies speed, overshoots and is deterministic per seed", () => {
    const p = bezier(a, b, 700, 5);
    const s = stats(p);
    expect(s.straightness).toBeLessThan(0.99);
    expect(s.speedCv).toBeGreaterThan(0.2);
    expect(JSON.stringify(bezier(a, b, 700, 5))).toBe(JSON.stringify(p));
    expect(JSON.stringify(bezier(a, b, 700, 6))).not.toBe(JSON.stringify(p));
    const last = p[p.length - 1]!;
    expect(Math.hypot(last.x - b.x, last.y - b.y)).toBeLessThan(2);
  });
  it("replay scales the recorded path and keeps its timing; the committed fixture is the seed-7 recording", () => {
    const rec = JSON.parse(readFileSync(resolve(import.meta.dirname, "../testdata/trajectory-human-1.json"), "utf8")) as RecordedTrajectory;
    expect(JSON.stringify(rec)).toBe(JSON.stringify(synthRecorded(7)));
    const p = replay(rec, a, b);
    expect(p[0]).toMatchObject({ x: 100, y: 100, t: 0 });
    const last = p[p.length - 1]!;
    expect(last.x).toBeCloseTo(700, 5);
    expect(last.y).toBeCloseTo(400, 5);
    expect(last.t).toBe(rec.points[rec.points.length - 1]!.t - rec.points[0]!.t);
    const s = stats(p);
    expect(s.speedCv).toBeGreaterThan(0.2);
  });
  it("rng is reproducible", () => {
    expect(rng(3)()).toBe(rng(3)());
  });
});

describe("proof of work (wire format 16.3)", () => {
  const seed = Buffer.from("0123456789abcdef").toString("base64url");
  it("nonce is 8 little-endian bytes as 16 lowercase hex chars", () => {
    expect(nonceHex(1n)).toBe("0100000000000000");
    expect(nonceHex(0x0102n)).toBe("0201000000000000");
    expect(nonceBytes(255n)[0]).toBe(255);
  });
  it("leadingZeroBits", () => {
    expect(leadingZeroBits(Buffer.from([0, 0, 0x10]))).toBe(19);
    expect(leadingZeroBits(Buffer.from([0x80]))).toBe(0);
    expect(leadingZeroBits(Buffer.from([0, 0]))).toBe(16);
  });
  it("solves sha256 and verifies with one hash; a wrong nonce fails", () => {
    for (const bits of [8, 12, 14]) {
      const s = solvePow({ alg: "sha256", bits, seed });
      expect(verifyPow("sha256", seed, bits, s.nonce)).toBe(true);
      expect(leadingZeroBits(powDigest("sha256", Buffer.from(seed, "base64url"), Buffer.from(s.nonce, "hex")))).toBeGreaterThanOrEqual(bits);
    }
    expect(verifyPow("sha256", seed, 20, "0000000000000000")).toBe(false);
    expect(verifyPow("sha256", seed, 8, "zz")).toBe(false);
  });
  it("hash input is ab-pow-1| || seed bytes || nonce (test vector)", () => {
    const d = powDigest("sha256", Buffer.from(seed, "base64url"), nonceBytes(7n));
    expect(d.toString("hex")).toBe(createHash("sha256").update("ab-pow-1|").update(Buffer.from(seed, "base64url")).update(Buffer.from([7, 0, 0, 0, 0, 0, 0, 0])).digest("hex"));
  });
  it("argon2id solves and verifies (low bits)", () => {
    const s = solvePow({ alg: "argon2id", bits: 3, seed });
    expect(verifyPow("argon2id", seed, 3, s.nonce)).toBe(true);
  });
  it("decodes a ticket and finds it in a page", () => {
    const body = { cid: "c", rid: "r", lid: "l", iph: "i", exp: 1, alg: "sha256", bits: 12, seed };
    const ticket = `${Buffer.from(JSON.stringify(body)).toString("base64url")}.${Buffer.from("sig".repeat(10)).toString("base64url")}`;
    expect(decodeTicket(ticket)).toMatchObject({ bits: 12, seed, alg: "sha256" });
    expect(parsePowPage(`<html><script id="ab-boot" type="application/json">{"t":"${ticket}"}</script></html>`)?.ticket).toBe(ticket);
    expect(parsePowPage("<html></html>", `https://x/__ab/c/p?t=${ticket}`)?.body.bits).toBe(12);
    expect(parsePowPage("<html>nothing</html>")).toBeUndefined();
  });
});

describe("Web Bot Auth (RFC 9421)", () => {
  const authority = "edge.example:8443";
  const origin = "https://agent.example:7443";
  const key = newAgentKey();
  const verify = (h: ReturnType<typeof signRequest>, over: Partial<Parameters<typeof verifyRequest>[0]> = {}) =>
    verifyRequest({ authority, signatureAgent: h["Signature-Agent"], signatureInput: h["Signature-Input"], signature: h.Signature, keys: [key.jwk], ...over });

  it("signs @authority + signature-agent with Ed25519 and tag web-bot-auth; verifier accepts", () => {
    const h = signRequest(key, origin, authority);
    expect(h["Signature-Agent"]).toBe(`"${origin}"`);
    expect(h["Signature-Input"]).toMatch(/^sig1=\("@authority" "signature-agent"\);created=\d+;keyid="[^"]+";alg="ed25519";expires=\d+;nonce="[^"]+";tag="web-bot-auth"$/);
    expect(h.Signature).toMatch(/^sig1=:[A-Za-z0-9+/=]+:$/);
    const r = verify(h);
    expect(r).toMatchObject({ ok: true, agent: origin, keyid: key.keyid });
    expect(agentHost(h["Signature-Agent"])).toBe("agent.example:7443");
  });
  it("rejects a different authority, a wrong key, an old created and an unrelated tag", () => {
    const h = signRequest(key, origin, authority);
    expect(verify(h, { authority: "other.example" }).ok).toBe(false);
    expect(verify(h, { keys: [newAgentKey().jwk] }).ok).toBe(false);
    const stale = signRequest(key, origin, authority, { created: Math.floor(Date.now() / 1000) - 3600, expires: Math.floor(Date.now() / 1000) - 3300 });
    expect(verify(stale)).toMatchObject({ ok: false, reason: "time" });
    expect(verify({ ...h, "Signature-Input": h["Signature-Input"].replace("web-bot-auth", "other") })).toMatchObject({ ok: false });
    const wrong = signRequest(key, origin, authority, { signWith: newAgentKey().privateKey });
    expect(verify(wrong)).toMatchObject({ ok: false, reason: "signature" });
  });
  it("keyid is the RFC 7638 thumbprint", () => {
    expect(key.keyid).toBe(thumbprint(key.jwk));
    // RFC 8037 appendix A.3: thumbprint of the Ed25519 example key
    expect(thumbprint({ crv: "Ed25519", kty: "OKP", x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" })).toBe("kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k");
  });
  it("reproduces the RFC 9421 appendix B.2.6 Ed25519 signature (signature base construction)", () => {
    const params = '("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519"';
    const base = signatureBase(
      [
        { name: "date", value: "Tue, 20 Apr 2021 02:07:55 GMT" },
        { name: "@method", value: "POST" },
        { name: "@path", value: "/foo" },
        { name: "@authority", value: "example.com" },
        { name: "content-type", value: "application/json" },
        { name: "content-length", value: "18" },
      ],
      params,
    );
    expect(base.split("\n")[0]).toBe('"date": Tue, 20 Apr 2021 02:07:55 GMT');
    expect(base.split("\n").pop()).toBe(`"@signature-params": ${params}`);
    const sig = edSign(null, Buffer.from(base), privateKeyFromPkcs8("MC4CAQAwBQYDK2VwBCIEIJ+DYvh6SEqVTm50DFtMDoQikTmiCqirVv9mWG9qfSnF")).toString("base64");
    expect(sig).toBe("wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==");
  });
  it("serves the key directory over HTTPS (own cert) with the JWKS and a max-age", async () => {
    const tls = await loadDirectoryTls(resolve(import.meta.dirname, ".."));
    const d = await startDirectory({ tls, port: 0, publicHost: "localhost", bind: "127.0.0.1" });
    try {
      const body = await new Promise<{ status: number; cc: string; json: { keys: unknown[] } }>((res, rej) => {
        const r = request({ host: "127.0.0.1", port: d.port, path: DIRECTORY_PATH, ca: tls.cert, servername: "localhost", rejectUnauthorized: true }, (resp) => {
          let t = "";
          resp.on("data", (c) => (t += c));
          resp.on("end", () => res({ status: resp.statusCode ?? 0, cc: String(resp.headers["cache-control"]), json: JSON.parse(t) as { keys: unknown[] } }));
        });
        r.on("error", rej);
        r.end();
      });
      expect(body.status).toBe(200);
      expect(body.cc).toContain("max-age=");
      expect(body.json.keys).toHaveLength(1);
      expect(d.host).toMatch(/^localhost:\d+$/);
      const h = d.agent.sign("edge.example") as unknown as ReturnType<typeof signRequest>;
      expect(verifyRequest({ authority: "edge.example", signatureAgent: h["Signature-Agent"], signatureInput: h["Signature-Input"], signature: h.Signature, keys: body.json.keys as never }).ok).toBe(true);
      const bad = d.agent.sign("edge.example", { wrongKey: true }) as unknown as ReturnType<typeof signRequest>;
      expect(verifyRequest({ authority: "edge.example", signatureAgent: bad["Signature-Agent"], signatureInput: bad["Signature-Input"], signature: bad.Signature, keys: body.json.keys as never }).ok).toBe(false);
    } finally {
      await d.close();
    }
  });
});

describe("credential-abuse and forgery payloads", () => {
  it("password spray = one password over many accounts; stuffing = many pairs over few sources", () => {
    const spray = attemptPlan("spray", "t1", 24, ["1.1.1.1", "2.2.2.2", "3.3.3.3"]);
    expect(new Set(spray.map((p) => p.password)).size).toBe(1);
    expect(new Set(spray.map((p) => p.username)).size).toBeGreaterThanOrEqual(5);
    const stuff = attemptPlan("stuffing", "t1", 36, ["9.9.9.9"]);
    expect(new Set(stuff.map((p) => p.password)).size).toBe(36);
    expect(new Set(stuff.map((p) => p.ip)).size).toBe(1);
    expect(spray.every((p) => p.username.endsWith("@victim.example"))).toBe(true);
  });
  it("the forged beacon is an aggregate (no raw coordinates, <= 8 KB) and too perfect", () => {
    const j = JSON.parse(forgedBeacon("cid.x")) as { l6: { pointer: { straightness: number; coalesced: number }; clicks: { centerDist: number[] } } };
    expect(forgedBeacon("cid.x").length).toBeLessThan(8192);
    expect(j.l6.pointer.straightness).toBe(1);
    expect(j.l6.pointer.coalesced).toBe(1);
    expect(j.l6.clicks.centerDist).toEqual([0]);
    expect(JSON.stringify(j)).not.toMatch(/"x":|"y":/);
  });
  it("variant forger: wrong-var changes the variant, both use a random 22-char token", () => {
    const t = `${Buffer.from(JSON.stringify({ tid: "t", var: 9 })).toString("base64url")}.sig`;
    expect(forgeVm(t, "wrong-var").var).toBe(10);
    expect(forgeVm(t, "bad-token").var).toBe(9);
    expect(forgeVm(t, "bad-token").tok).toHaveLength(22);
  });
});
