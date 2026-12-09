// Device key (architecture 16.3) in headless Chromium, Firefox and WebKit against the local edge stand-in.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { chromium, firefox, webkit, type BrowserContext } from "playwright";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { keyStatus, verifyKeySignature, type DeviceKeyProof } from "@antibot/contracts";
import { build } from "../../scripts/build.mjs";
import { startServer, type TestServer } from "../helpers/server.js";

let outDir = "";
let bundle = "";
beforeAll(async () => {
  outDir = mkdtempSync(join(tmpdir(), "ab-sensor-key-"));
  bundle = (await build({ outDir })).path;
});
afterAll(() => outDir && rmSync(outDir, { recursive: true, force: true }));

const sha256 = (b: Uint8Array): Uint8Array => new Uint8Array(createHash("sha256").update(b).digest());

async function visit(ctx: BrowserContext, srv: TestServer): Promise<{ key: DeviceKeyProof | undefined; tid: string; ms: number | undefined; payload: Record<string, unknown> }> {
  const page = await ctx.newPage();
  const before = srv.collected.length;
  await page.goto(srv.origin + "/go");
  await page.waitForURL((u) => u.pathname === "/done", { timeout: 20000 });
  await page.close();
  const rec = srv.collected[before]!;
  expect(rec.payloadErrors).toEqual([]);
  const p = rec.payload as { key?: DeviceKeyProof; perf?: { probes?: Record<string, number> } };
  return { key: p.key, tid: rec.tid, ms: p.perf?.probes?.["key"], payload: rec.payload as Record<string, unknown> };
}

// Firefox headless needs 110-640 ms for the key probe on this host (budget 50 ms), so a load may omit the key: retry up to three loads.
async function visitKey(ctx: BrowserContext, srv: TestServer): ReturnType<typeof visit> {
  let v = await visit(ctx, srv);
  for (let n = 0; n < 2 && !v.key; n++) v = await visit(ctx, srv);
  return v;
}

for (const [name, type] of [["chromium", chromium], ["firefox", firefox], ["webkit", webkit]] as const) {
  describe(`device key ${name} (headless)`, () => {
    it("persists across page loads in one context, differs per context, verifies, and is not extractable", async () => {
      const browser = await type.launch({ headless: true });
      const srv = await startServer(bundle);
      try {
        const ctxA = await browser.newContext();
        // A first-ever key generation may exceed the 50 ms budget (then the key is absent for that load and stored for the next one).
        let first = await visit(ctxA, srv);
        const times = [first.ms];
        // Firefox headless needs 120-540 ms for key generation on this host, so allow up to three loads before the key is stored.
        for (let n = 0; n < 2 && !first.key; n++) first = await visit(ctxA, srv);
        times.push(first.ms);
        expect(first.key, "key present within three loads").toBeDefined();
        const second = await visitKey(ctxA, srv);
        const third = await visitKey(ctxA, srv);
        times.push(second.ms, third.ms);
        console.log(`KEY ${name} probe ms per load: ${JSON.stringify(times)}`);
        for (const v of [first, second, third]) {
          expect(v.key).toBeDefined();
          expect(v.key!.kid).toMatch(/^[A-Za-z0-9_-]{22}$/);
          expect(await verifyKeySignature(v.key!.jwk, v.tid, v.key!.sig)).toBe(true);
          expect(await keyStatus(v.key, v.tid, sha256)).toBe("ok");
        }
        expect(second.key!.kid).toBe(first.key!.kid);
        expect(third.key!.kid).toBe(first.key!.kid);
        // a signature is bound to its ticket id
        expect(await verifyKeySignature(second.key!.jwk, third.tid, second.key!.sig)).toBe(false);
        expect(second.key!.sig).not.toBe(third.key!.sig);

        // the private key: not extractable, usable only to sign
        const page = await ctxA.newPage();
        await page.goto(srv.origin + "/done");
        const probe = await page.evaluate(
          () =>
            new Promise<{ extractable: boolean; usages: string[]; exportRejected: boolean; hasJwkField: boolean }>((resolve, reject) => {
              const open = indexedDB.open("ab", 1);
              open.onerror = () => reject(open.error);
              open.onsuccess = () => {
                const g = open.result.transaction("k", "readonly").objectStore("k").get("dk");
                g.onsuccess = async () => {
                  const rec = g.result as { priv: CryptoKey; jwk: unknown };
                  let exportRejected = false;
                  try {
                    await crypto.subtle.exportKey("jwk", rec.priv);
                  } catch {
                    exportRejected = true;
                  }
                  resolve({ extractable: rec.priv.extractable, usages: rec.priv.usages, exportRejected, hasJwkField: !!rec.jwk });
                };
                g.onerror = () => reject(g.error);
              };
            }),
        );
        await page.close();
        expect(probe).toEqual({ extractable: false, usages: ["sign"], exportRejected: true, hasJwkField: true });

        // a new browser context is a new profile: new key
        const ctxB = await browser.newContext();
        let other = await visit(ctxB, srv);
        for (let n = 0; n < 2 && !other.key; n++) other = await visit(ctxB, srv);
        expect(other.key).toBeDefined();
        expect(other.key!.kid).not.toBe(first.key!.kid);
        expect(await keyStatus(other.key, other.tid, sha256)).toBe("ok");
        await ctxA.close();
        await ctxB.close();
      } finally {
        await browser.close();
        await srv.close();
      }
    });

    it("the payload stays under 32 KB and only a key proof (no private material) is sent", async () => {
      const browser = await type.launch({ headless: true });
      const srv = await startServer(bundle);
      try {
        const ctx = await browser.newContext();
        await visit(ctx, srv);
        const v = await visit(ctx, srv);
        expect(JSON.stringify(v.payload).length).toBeLessThan(32 * 1024);
        const key = (v.payload["key"] ?? {}) as Record<string, unknown>;
        expect(Object.keys(key).sort()).toEqual(["jwk", "kid", "sig"]);
        expect(Object.keys(key["jwk"] as object).sort()).toEqual(["crv", "kty", "x", "y"]);
        await ctx.close();
      } finally {
        await browser.close();
        await srv.close();
      }
    });
  });
}
