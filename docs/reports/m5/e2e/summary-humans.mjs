// T-064a: overall human false-positive table from the harness matrix.json files (no ClickHouse needed).
//   node docs/reports/m5/e2e/summary-humans.mjs <matrix.json> ...
import { readFileSync } from "node:fs";
const recs = process.argv.slice(2).flatMap((f) => JSON.parse(readFileSync(f, "utf8")).records).filter((r) => r.expected === "human" && r.group === "human" && !r.humanScripted);
const fp = (r) => !["destination", "targeted"].includes(r.attribution.outcome);
const rows = {};
const add = (k, r) => { const g = (rows[k] ??= { n: 0, err: 0, fp: 0, ph: {}, out: {} }); if (r.attribution.outcome === "error") { g.err++; return; } g.n++; if (fp(r)) { g.fp++; const p = r.attribution.deciding ?? "?"; g.ph[p] = (g.ph[p] ?? 0) + 1; g.out[r.attribution.outcome] = (g.out[r.attribution.outcome] ?? 0) + 1; } };
for (const r of recs) {
  const ipc = r.ipClass ?? "?", cls = r.humanClass ?? "?";
  add("ALL", r); add(`class ${cls}`, r); add(`ip ${ipc}`, r); add(`class ${cls} / ip ${ipc}`, r); add(`browser ${r.profileId.split("-")[1]}`, r); add(`variant ${r.profileId.split("-").slice(2, -1).join("-")}`, r);
}
console.log("| cell | n (errors excluded) | false positives | split by deciding phase | outcomes |\n|---|---|---|---|---|");
for (const [k, g] of Object.entries(rows).sort()) console.log(`| ${k} | ${g.n} (${g.err}) | ${g.fp} (${(100 * g.fp / Math.max(1, g.n)).toFixed(1)} %) | ${JSON.stringify(g.ph)} | ${JSON.stringify(g.out)} |`);
