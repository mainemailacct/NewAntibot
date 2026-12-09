// T-064b helper: headed-bot table from harness matrix.json file(s) joined with the live ClickHouse decision_events.
//   node docs/reports/m5/e2e/summary-bots.mjs <matrix.json> [...]
// Per profile x scenario: n, passed (reached the destination), of those how many were served the interactive step first (puzzle solved),
// caught (not destination: decoy / stuck_puzzle / stuck_pow), runs with l3.auto.cdp, runs served the interactive step, max risk.
import { readFileSync } from "node:fs";
const files = process.argv.slice(2).filter((a) => a.endsWith(".json"));
const recs = files.flatMap((f) => JSON.parse(readFileSync(f, "utf8")).records);
const ch = async (sql) => (await (await fetch("http://localhost:8123/?user=antibot&password=antibot&default_format=JSONEachRow", { method: "POST", body: sql })).text()).trim().split("\n").filter(Boolean).map((l) => JSON.parse(l));
const ev = new Map();
for (let i = 0; i < recs.length; i += 300) {
  const q = recs.slice(i, i + 300).map((r) => `'${r.slug}'`).join(",");
  for (const e of await ch(`select slug, phase, outcome, risk, interactive_reason ir, arrayMap(s -> s.id, signals) ids from antibot.decision_events where slug in (${q})`)) (ev.get(e.slug) ?? ev.set(e.slug, []).get(e.slug)).push(e);
}
const g = new Map();
for (const r of recs) {
  const k = `${r.profileId} | ${r.scenarioId}`;
  const c = g.get(k) ?? g.set(k, { n: 0, pass: 0, passAfterStep: 0, cdp: 0, step: 0, risk: 0, out: {}, lsig: {} }).get(k);
  const es = ev.get(r.slug) ?? [];
  c.n++;
  const o = r.attribution.outcome;
  c.out[o] = (c.out[o] ?? 0) + 1;
  const served = es.some((e) => e.ir || e.outcome === "puzzle");
  if (served) c.step++;
  if (o === "destination") { c.pass++; if (served) c.passAfterStep++; }
  if (es.some((e) => e.ids.includes("l3.auto.cdp"))) c.cdp++;
  for (const e of es) for (const id of e.ids) if (id.startsWith("l6.") || id === "l7.puzzle.failed") c.lsig[id] = Math.max(c.lsig[id] ?? 0, 1);
  c.risk = Math.max(c.risk, ...es.map((e) => e.risk));
}
console.log("| bot | scenario | n | passed | of which after the puzzle | served the step | l3.auto.cdp | max risk | outcomes | l6/puzzle signals |\n|---|---|---|---|---|---|---|---|---|---|");
for (const [k, c] of [...g].sort()) console.log(`| ${k.replace(" | ", " | ")} | ${c.n} | ${c.pass} | ${c.passAfterStep} | ${c.step} | ${c.cdp} | ${Math.round(c.risk)} | ${Object.entries(c.out).map(([a, b]) => `${a} ${b}`).join(", ")} | ${Object.keys(c.lsig).join(", ") || "-"} |`);
