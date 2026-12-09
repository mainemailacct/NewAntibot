import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { canonical } from "../../src/poly/canon.js";
import { applyVariant, vmToken } from "../../src/poly/index.js";
import { fieldName, renameKeys } from "../../src/poly/rename.js";
import { sha256 } from "../../src/poly/sha256.js";
import { runVm } from "../../src/poly/vm.js";
import { makeVariant, schemaPaths } from "../../scripts/lib/variants.mjs";
import { makeRng, genVariantProgram } from "../../scripts/lib/vmgen.mjs";
import { createHash } from "node:crypto";

const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");

describe("sha256", () => {
  it("matches node:crypto for many lengths", () => {
    const rng = makeRng(5);
    for (const n of [0, 1, 3, 55, 56, 57, 63, 64, 65, 119, 120, 128, 1000, 5000]) {
      const b = Uint8Array.from({ length: n }, () => rng.int(256));
      expect(hex(sha256(b))).toBe(createHash("sha256").update(b).digest("hex"));
    }
  });
});

describe("canonical", () => {
  it("sorts keys, drops whitespace and escapes like JSON.stringify", () => {
    const raw = String.fromCharCode(120, 34, 10, 1);
    expect(canonical({ b: 1, a: [true, null, raw], c: { z: 1.5, y: undefined } })).toBe('{"a":[true,null,' + JSON.stringify(raw) + '],"b":1,"c":{"z":1.5}}');
    expect(canonical("😀")).toBe('"😀"');
  });
  it("sorts by UTF-16 code units", () => {
    expect(canonical({ "😀": 1, "￿": 2 })).toBe('{"😀":1,"￿":2}');
  });
});

describe("vm", () => {
  it("re-runs the committed Go parity vectors", () => {
    const v = JSON.parse(readFileSync(new URL("../../../edge/internal/variant/testdata/vm_vectors.json", import.meta.url), "utf8")) as {
      cases: { p: number[]; d?: number[]; in: { mem: string; out: string | null }[] }[];
    };
    expect(v.cases.length).toBeGreaterThanOrEqual(1000);
    for (const c of v.cases)
      for (const i of c.in) {
        const out = runVm(c.p, Buffer.from(i.mem, "hex"), c.d);
        expect(out ? hex(out) : null).toBe(i.out);
      }
  });
  it("faults on bad programs", () => {
    expect(runVm([7], new Uint8Array(1))).toBeNull();
    expect(runVm([99], new Uint8Array(1))).toBeNull();
    expect(runVm([19, -2], new Uint8Array(1))).toBeNull(); // endless loop hits the step limit
    expect(runVm([0, 1], new Uint8Array(0))).toBeNull();
  });
  it("every input byte of a variant program influences the token", () => {
    const prog = genVariantProgram(makeRng(9));
    const base = Uint8Array.from({ length: 54 }, (_, i) => i * 3);
    const ref = hex(runVm(prog, base)!);
    for (let i = 0; i < 54; i++) {
      const m = base.slice();
      m[i] = (m[i] as number) ^ 1;
      expect(hex(runVm(prog, m)!)).not.toBe(ref);
    }
  });
});

describe("variants", () => {
  it("field names are unique per parent, differ between variants and cover the schema", async () => {
    const a = await makeVariant(0);
    const b = await makeVariant(1);
    const paths = schemaPaths();
    expect(paths).toContain("l3.headless.plugins");
    expect(Object.keys(a.file.map).length).toBe(paths.length);
    let same = 0;
    for (const p of paths) if (a.file.map[p] === b.file.map[p]) same++;
    expect(same).toBeLessThan(3);
    expect(a.data.p).not.toEqual(b.data.p);
    expect(a.data.d).not.toEqual(b.data.d);
  });
  it("applyVariant renames every key, adds vm and the token is reproducible", async () => {
    const v = await makeVariant(3);
    const payload = { v: 1, l3: { webdriver: false, autoGlobals: ["x"] }, perf: { probes: { canvas: 1 } } };
    const wire = applyVariant(payload as never, "t".repeat(22), v.data) as Record<string, unknown>;
    expect(Object.keys(wire).sort()).toEqual([fieldName(v.data.s, "v"), fieldName(v.data.s, "l3"), fieldName(v.data.s, "perf"), fieldName(v.data.s, "vm")].sort());
    expect(JSON.stringify(wire)).not.toContain("webdriver");
    expect(JSON.stringify(wire)).toContain("canvas"); // dynamic container members keep their names
    const tok = vmToken(payload, "t".repeat(22), v.data.p, v.data.d);
    expect(tok).toHaveLength(22);
    expect(vmToken(payload, "u".repeat(22), v.data.p, v.data.d)).not.toBe(tok);
    expect(vmToken({ ...payload, v: 2 }, "t".repeat(22), v.data.p, v.data.d)).not.toBe(tok);
  });
  it("is the identity without variant data", () => {
    const p = { v: 1 } as never;
    expect(applyVariant(p, "x", null)).toBe(p);
    expect(renameKeys({ a: [{ b: 1 }] }, 1)).not.toEqual({ a: [{ b: 1 }] });
  });
  it("every key path of the real browser fixtures is mapped", () => {
    const paths = new Set(schemaPaths());
    const bad: string[] = [];
    const walk = (v: unknown, p: string): void => {
      if (Array.isArray(v)) return v.forEach((x) => walk(x, p));
      if (v && typeof v === "object") {
        if (p === "perf.probes") return;
        for (const [k, c] of Object.entries(v)) {
          const q = p ? p + "." + k : k;
          if (!paths.has(q)) bad.push(q);
          walk(c, q);
        }
      }
    };
    for (const f of ["chromium-headless", "firefox-headless", "webkit-headless", "chromium-headed", "firefox-headed", "webkit-headed"]) {
      const j = JSON.parse(readFileSync(new URL(`../fixtures/${f}.full.json`, import.meta.url), "utf8")) as Record<string, unknown>;
      walk(j.payload ?? j, "");
    }
    expect([...new Set(bad)]).toEqual([]);
  });
});
