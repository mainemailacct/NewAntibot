import { afterAll, describe, expect, it } from "vitest";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { build } from "../../scripts/build.mjs";
import { allProbes } from "../../src/probes/index.js";
import { l3Probes } from "../../src/probes/l3.js";
import { l4Probes } from "../../src/probes/l4.js";
import { l5Probes } from "../../src/probes/l5.js";

const dirs: string[] = [];
const tmp = (): string => {
  const d = mkdtempSync(join(tmpdir(), "ab-sensor-build-"));
  dirs.push(d);
  return d;
};
afterAll(() => dirs.forEach((d) => rmSync(d, { recursive: true, force: true })));

describe("build", () => {
  it("emits a valid manifest and bundle within the size budget; two builds differ", async () => {
    const a = await build({ outDir: tmp() });
    const b = await build({ outDir: tmp() });
    const bytesA = readFileSync(a.path);
    expect(bytesA.equals(readFileSync(b.path))).toBe(false);
    expect(a.manifest.buildId).not.toBe(b.manifest.buildId);
    const m = a.manifest;
    expect(m.buildId).toBe(createHash("sha256").update(bytesA).digest("hex").slice(0, 12));
    expect(m.file).toBe(`sensor.${m.buildId}.js`);
    expect(m.sri).toBe("sha384-" + createHash("sha384").update(bytesA).digest("base64"));
    expect(m.schemaVersion).toBe(2);
    expect(m.beacon.file).toBe(`beacon.${m.buildId}.js`);
    expect(m.beacon.sri).toBe("sha384-" + createHash("sha384").update(readFileSync(a.beaconPath)).digest("base64"));
    expect(new Date(m.createdAt).toISOString()).toBe(m.createdAt);
    expect(gzipSync(bytesA).length).toBeLessThanOrEqual(35 * 1024);
    expect(gzipSync(readFileSync(a.beaconPath)).length).toBeLessThanOrEqual(6 * 1024);
    expect(readdirSync(join(a.path, "..")).sort()).toEqual(["manifest.json", "variants", m.file, m.beacon.file, m.challenge.file, m.challenge.worker].sort());
  });

  it("keeps only the latest bundle in the output dir", async () => {
    const d = tmp();
    await build({ outDir: d });
    const r = await build({ outDir: d });
    expect(readdirSync(d).filter((f) => f.endsWith(".js")).sort()).toEqual([r.manifest.file, r.manifest.beacon.file, r.manifest.challenge.file, r.manifest.challenge.worker].sort());
  });

  it("bundle is CSP-clean and privacy-clean (no eval, storage, cookies)", async () => {
    const r = await build({ outDir: tmp(), obfuscate: false });
    const code = readFileSync(r.path, "utf8");
    expect(code).not.toMatch(/\beval\s*\(|new Function|setTimeout\(\s*["'`]/);
    // The only storage the sensor touches is the device key's IndexedDB `ab`/`k` (architecture 16.3).
    expect(code).not.toMatch(/localStorage|sessionStorage|document\.cookie|openDatabase/);
    expect(code).not.toMatch(/https?:\/\//);
  });

  it("beacon bundle uses no storage, cookies, eval or globals", async () => {
    const r = await build({ outDir: tmp() });
    const code = readFileSync(r.beaconPath, "utf8");
    expect(code).not.toMatch(/\beval\s*\(|new Function|localStorage|sessionStorage|indexedDB|document\.cookie|openDatabase/);
    expect(code).not.toMatch(/https?:\/\//);
    expect(code).toMatch(/^(?:"use strict";)?\(\(\)=>\{|^\(function/); // one IIFE: no top-level declarations
  });
});

describe("polymorphic build (T-033)", () => {
  it("emits N variants with SRI, server-only maps/programs, distinct structure; the largest stays under 30 KB gzip", async () => {
    const d = tmp();
    const r = await build({ outDir: d, variants: 6 });
    const m = r.manifest;
    expect(m.variants?.length).toBe(6);
    const codes = m.variants!.map((v) => readFileSync(join(d, v.file)));
    codes.forEach((b, i) => expect(m.variants![i]!.sri).toBe("sha384-" + createHash("sha384").update(b).digest("base64")));
    expect(new Set(codes.map((b) => createHash("sha256").update(b).digest("hex"))).size).toBe(6);
    expect(r.variantMaxGzip).toBeLessThanOrEqual(30 * 1024);
    const files = [0, 1, 2].map((i) => JSON.parse(readFileSync(join(d, "variants", `${i}.json`), "utf8")) as { id: number; map: Record<string, string>; program: number[]; perm: number[] });
    expect(files[0]!.id).toBe(0);
    // field names and programs differ between variants (structure, not whitespace)
    const same = Object.keys(files[0]!.map).filter((k) => files[0]!.map[k] === files[1]!.map[k]);
    expect(same.length).toBeLessThan(3);
    expect(files[0]!.program).not.toEqual(files[1]!.program);
    expect(files[0]!.perm).not.toEqual(files[1]!.perm);
    // the maps never appear in any served file, and the variant file names are not in any served script
    for (const b of codes) expect(b.toString("utf8")).not.toContain(files[0]!.map["l3.webdriver"]! + '":');
    expect(readdirSync(d).some((f) => f.endsWith(".json") && f !== "manifest.json")).toBe(false);
  });
  it("two polymorphic builds are never byte-identical", async () => {
    const a = await build({ outDir: tmp(), variants: 2 });
    const b = await build({ outDir: tmp(), variants: 2 });
    expect(readFileSync(a.variantPaths[0]!).equals(readFileSync(b.variantPaths[0]!))).toBe(false);
    expect(a.manifest.variants![0]!.sri).not.toBe(b.manifest.variants![0]!.sri);
  });
  it("challenge script and worker are CSP-clean (no eval) and small", async () => {
    const r = await build({ outDir: tmp() });
    for (const p of [r.challengePath, r.workerPath]) expect(readFileSync(p, "utf8")).not.toMatch(/\beval\s*\(|new Function|localStorage|sessionStorage|document\.cookie/);
    expect(r.challengeGzip).toBeLessThan(12 * 1024);
    expect(r.workerGzip).toBeLessThan(14 * 1024);
  });
});

describe("probe registry", () => {
  it("starts every defined probe exactly once", () => {
    const defined = [...l3Probes, ...l4Probes, ...l5Probes].map((p) => p.name).sort();
    expect(allProbes.map((p) => p.name).filter((n) => n !== "key").sort()).toEqual(defined);
    expect(new Set(defined).size).toBe(defined.length);
  });
});

describe("critical-path schedule (T-031)", () => {
  const names = allProbes.map((p) => p.name);
  it("hash components come right after the cheap probes and before every other heavy probe", () => {
    const hash = allProbes.filter((p) => p.hash).map((p) => p.name).sort();
    expect(hash).toEqual(["canvas", "fonts", "webgl"]);
    const firstHash = Math.min(...hash.map((n) => names.indexOf(n)));
    for (const heavy of ["audio", "hw", "webrtc"]) expect(names.indexOf(heavy), heavy).toBeGreaterThan(firstHash);
  });
  it("the L3 iframe probe runs before the hash components (its verdict must not depend on their overrun)", () => {
    expect(names.indexOf("iframe")).toBeLessThan(names.indexOf("webgl"));
    expect(names.indexOf("tz")).toBeLessThan(names.indexOf("webgl"));
  });
  it("webrtc starts last and only with budget; the key is gated before the heavy probes", () => {
    const rtc = allProbes.find((p) => p.name === "webrtc");
    expect(rtc?.late).toBe(true);
    expect(names[names.length - 1]).toBe("webrtc");
    expect(allProbes.find((p) => p.name === "key")?.gate).toBe(true);
    expect(names.indexOf("key")).toBeLessThan(names.indexOf("webgl"));
    expect(names.indexOf("key")).toBeGreaterThan(names.indexOf("iframe")); // the cheap probes give the IndexedDB chain time before the gate
  });
  it("verdict-critical L3 probes stay critical and audio is optional", () => {
    expect(allProbes.filter((p) => p.critical).map((p) => p.name).sort()).toEqual(["autoGlobals", "cdp", "nativeTamper", "webdriver"]);
    expect(allProbes.find((p) => p.name === "audio")?.optional).toBe(true);
  });
});
