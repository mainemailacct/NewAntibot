// Variant factory: per-variant field-name seed, VM program (own opcode numbering) and the server-only variants/<id>.json content.
import { randomInt } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { loadTs } from "./load-ts.mjs";
import { encodeProgram, genVariantProgram, makeRng, shufflePerm } from "./vmgen.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "../..");

/** Every payload key path of the JSON schema (dotted; arrays add no segment); dynamic containers (`*`) are excluded. */
export function schemaPaths() {
  const s = JSON.parse(readFileSync(join(root, "../contracts/schemas/sensor-payload.schema.json"), "utf8"));
  const out = [];
  const walk = (n, p) => {
    if (!n) return;
    if (n.$ref) {
      let t = s;
      for (const x of n.$ref.replace("#/", "").split("/")) t = t[x];
      n = t;
    }
    if (n.properties) {
      for (const k of Object.keys(n.properties)) {
        const q = p ? p + "." + k : k;
        out.push(q);
        walk(n.properties[k], q);
      }
    }
    if (n.items) walk(n.items, p);
  };
  walk(s, "");
  return [...new Set(out)];
}

let renameMod;
/** Create variant `id`. Returns `{ file, data }`: `file` = variants/<id>.json, `data` = the `__AB_V__` constant for the bundle. */
export async function makeVariant(id, extra = []) {
  renameMod ??= await loadTs("src/poly/rename.ts");
  const paths = [...new Set([...schemaPaths(), ...extra])];
  for (;;) {
    const seed = randomInt(1, 2 ** 32 - 1);
    const map = {};
    const seen = new Set();
    let ok = true;
    for (const p of paths) {
      const name = renameMod.fieldName(seed, p);
      const parent = p.includes(".") ? p.slice(0, p.lastIndexOf(".")) : "";
      if (seen.has(parent + "\0" + name)) { ok = false; break; }
      seen.add(parent + "\0" + name);
      map[p] = name;
    }
    if (!ok) continue; // sibling collision: draw another seed
    const rng = makeRng(randomInt(1, 2 ** 31 - 1));
    const program = genVariantProgram(rng);
    const { perm, decode } = shufflePerm(rng);
    return {
      file: { id, seed, map, program, perm },
      data: { i: id, s: seed, p: encodeProgram(program, perm), d: decode },
    };
  }
}
