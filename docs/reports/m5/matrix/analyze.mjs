// T-063c helper: joins a harness matrix.json with the live ClickHouse decision_events (by slug) and prints markdown tables.
//   node docs/reports/m5/matrix/analyze.mjs <matrix.json> [--signals id1,id2] [--baseline <T-042b matrix.json>]
// Per (profile, scenario): runs, detected, final outcomes, interactive-step runs (interactive_reason) and the number of runs in which a signal fired.
import { readFileSync } from "node:fs";
const file = process.argv[2];
const sigArg = process.argv.find((a, i) => process.argv[i - 1] === "--signals");
const baseArg = process.argv.find((a, i) => process.argv[i - 1] === "--baseline");
const SIGNALS = (sigArg ?? "l6.pointer.linear,l6.pointer.synthetic,l6.pointer.uncoalesced,l3.auto.cdp,l6.click.centered,l6.drag.robotic").split(",");
const recs = JSON.parse(readFileSync(file, "utf8")).records;
const ch = async (sql) => (await (await fetch("http://localhost:8123/?user=antibot&password=antibot&default_format=JSONEachRow", { method: "POST", body: sql })).text()).trim().split("\n").filter(Boolean).map((l) => JSON.parse(l));
const slugs = recs.map((r) => r.slug);
const ev = [];
for (let i = 0; i < slugs.length; i += 300) {
  const q = slugs.slice(i, i + 300).map((s) => `'${s}'`).join(",");
  ev.push(...(await ch(`select slug, phase, action, outcome, risk, interactive_reason, captcha_provider, captcha_status, arrayMap(s -> s.id, signals) ids from antibot.decision_events where slug in (${q})`)));
}
const bySlug = new Map();
for (const e of ev) (bySlug.get(e.slug) ?? bySlug.set(e.slug, []).get(e.slug)).push(e);
const detected = (r) => !["destination", "targeted"].includes(r.attribution.outcome) && r.attribution.outcome !== "error";
const groups = new Map();
for (const r of recs) {
  const k = `${r.profileId} | ${r.scenarioId}`;
  const g = groups.get(k) ?? groups.set(k, { n: 0, det: 0, out: {}, inter: 0, reasons: {}, sig: Object.fromEntries(SIGNALS.map((s) => [s, 0])), risk: [] }).get(k);
  g.n++;
  if (detected(r)) g.det++;
  g.out[r.attribution.outcome] = (g.out[r.attribution.outcome] ?? 0) + 1;
  const es = bySlug.get(r.slug) ?? [];
  const ir = es.map((e) => e.interactive_reason).find((x) => x);
  if (ir || es.some((e) => e.outcome === "puzzle" || e.outcome === "captcha")) { g.inter++; if (ir) g.reasons[ir] = (g.reasons[ir] ?? 0) + 1; }
  for (const s of SIGNALS) if (es.some((e) => e.ids.includes(s))) g.sig[s]++;
  g.risk.push(Math.round(Math.max(0, ...es.map((e) => e.risk))));
}
const base = baseArg ? new Map() : null;
if (base) {
  const bm = new Map();
  for (const r of JSON.parse(readFileSync(baseArg, "utf8")).records) {
    const k = `${r.profileId} | ${r.scenarioId}`;
    const g = bm.get(k) ?? bm.set(k, [0, 0]).get(k);
    g[1]++;
    if (detected(r)) g[0]++;
  }
  for (const [k, v] of bm) base.set(k, v);
}
const sigCols = SIGNALS.map((s) => s.replace(/^l\d\./, ""));
console.log(`| profile | scenario | n | detected | outcomes | interactive step | reasons | max risk | ${sigCols.join(" | ")} |${base ? " T-042b |" : ""}`);
console.log(`|${"---|".repeat(8 + SIGNALS.length + (base ? 1 : 0))}`);
for (const [k, g] of [...groups].sort()) {
  const [p, s] = k.split(" | ");
  const b = base?.get(k);
  console.log(`| ${p} | ${s} | ${g.n} | ${g.det} | ${Object.entries(g.out).map(([a, b2]) => `${a} ${b2}`).join(", ")} | ${g.inter} | ${Object.entries(g.reasons).map(([a, b2]) => `${a} ${b2}`).join(", ") || "-"} | ${Math.max(...g.risk)} | ${SIGNALS.map((x) => g.sig[x]).join(" | ")} |${base ? ` ${b ? `${b[0]}/${b[1]}` : "n/a"} |` : ""}`);
}
