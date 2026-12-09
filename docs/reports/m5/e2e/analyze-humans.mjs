// T-064a helper: joins harness matrix.json file(s) (headed human runs) with the live ClickHouse decision_events (by slug).
//   node docs/reports/m5/e2e/analyze-humans.mjs <matrix.json> [<matrix.json> ...] [--by profile|scenario|both] [--json out.json]
// Per group: n, outcomes, FP split by deciding phase (request / sensor / challenge), runs that were served a PoW (pow_ms p50/p95),
// runs served the interactive step (interactive_reason), puzzle outcome, round trip p50/p95, max risk, positive signals fired (runs).
import { readFileSync, writeFileSync } from "node:fs";
const args = process.argv.slice(2);
const files = args.filter((a, i) => a.endsWith(".json") && args[i - 1] !== "--json");
const by = args.find((a, i) => args[i - 1] === "--by") ?? "both";
const jsonOut = args.find((a, i) => args[i - 1] === "--json");
const recs = files.flatMap((f) => JSON.parse(readFileSync(f, "utf8")).records);
const ch = async (sql) => (await (await fetch("http://localhost:8123/?user=antibot&password=antibot&default_format=JSONEachRow", { method: "POST", body: sql })).text()).trim().split("\n").filter(Boolean).map((l) => JSON.parse(l));
const slugs = recs.map((r) => r.slug);
const ev = [];
for (let i = 0; i < slugs.length; i += 300) {
  const q = slugs.slice(i, i + 300).map((s) => `'${s}'`).join(",");
  ev.push(...(await ch(`select slug, phase, action, outcome, risk, pow_ms, interactive_reason, captcha_provider, captcha_status, arrayMap(s -> (s.id, s.points), signals) sg from antibot.decision_events where slug in (${q})`)));
}
const bySlug = new Map();
for (const e of ev) (bySlug.get(e.slug) ?? bySlug.set(e.slug, []).get(e.slug)).push(e);
const q = (a, p) => { if (!a.length) return null; const s = [...a].sort((x, y) => x - y); return s[Math.min(s.length - 1, Math.floor(p * s.length))]; };
const fp = (r) => !["destination", "targeted"].includes(r.attribution.outcome) && r.attribution.outcome !== "error";
const groups = new Map();
for (const r of recs) {
  const k = by === "profile" ? r.profileId : by === "scenario" ? r.scenarioId : `${r.profileId} | ${r.scenarioId}`;
  const g = groups.get(k) ?? groups.set(k, { n: 0, err: 0, fp: 0, out: {}, fpPhase: {}, powRuns: 0, pow: [], inter: 0, reasons: {}, interOut: {}, rt: [], risk: [], sig: {}, cap: {} }).get(k);
  const es = bySlug.get(r.slug) ?? [];
  if (r.attribution.outcome === "error") { g.err++; continue; }
  g.n++;
  g.out[r.attribution.outcome] = (g.out[r.attribution.outcome] ?? 0) + 1;
  if (fp(r)) { g.fp++; const ph = r.attribution.deciding ?? "?"; g.fpPhase[ph] = (g.fpPhase[ph] ?? 0) + 1; }
  if (r.attribution.roundTripMs) g.rt.push(r.attribution.roundTripMs);
  const pw = es.filter((e) => e.pow_ms > 0).map((e) => e.pow_ms);
  if (pw.length || r.attribution.powPage || es.some((e) => e.outcome === "pow")) { g.powRuns++; g.pow.push(...pw); }
  const ir = es.map((e) => e.interactive_reason).find((x) => x);
  const served = ir || r.attribution.puzzlePage || es.some((e) => e.outcome === "puzzle" || e.outcome === "captcha");
  if (served) { g.inter++; const key = `${ir || "?"}${r.attribution.outcome !== "destination" ? "" : ""}`; g.reasons[key] = (g.reasons[key] ?? 0) + 1; g.interOut[r.attribution.outcome] = (g.interOut[r.attribution.outcome] ?? 0) + 1; }
  const cp = es.map((e) => e.captcha_provider && `${e.captcha_provider}/${e.captcha_status}`).find((x) => x);
  if (cp) g.cap[cp] = (g.cap[cp] ?? 0) + 1;
  g.risk.push(Math.max(0, ...es.map((e) => e.risk)));
  const seen = new Set();
  for (const e of es) for (const [id, pts] of e.sg) if (pts > 0 && !seen.has(id)) { seen.add(id); g.sig[id] = (g.sig[id] ?? 0) + 1; }
}
const fmt = (o) => Object.entries(o).map(([a, b]) => `${a} ${b}`).join(", ") || "-";
const rows = [];
console.log(`| ${by === "both" ? "profile | scenario" : "group"} | n (err) | outcomes | FP (by phase) | PoW served | PoW ms p50/p95 | interactive step (reason) | puzzle/captcha end | captcha | RT p50/p95 ms | max risk | positive signals (runs) |`);
console.log("|---|---|---|---|---|---|---|---|---|---|---|---|---|");
for (const [k, g] of [...groups].sort()) {
  const row = { group: k, n: g.n, err: g.err, outcomes: g.out, fp: g.fp, fpPhase: g.fpPhase, powRuns: g.powRuns, powP50: q(g.pow, 0.5), powP95: q(g.pow, 0.95), interactive: g.inter, reasons: g.reasons, interOut: g.interOut, captcha: g.cap, rtP50: q(g.rt, 0.5), rtP95: q(g.rt, 0.95), maxRisk: Math.round(Math.max(0, ...g.risk)), signals: g.sig };
  rows.push(row);
  console.log(`| ${k} | ${g.n} (${g.err}) | ${fmt(g.out)} | ${g.fp} (${fmt(g.fpPhase)}) | ${g.powRuns} | ${row.powP50 ?? "-"}/${row.powP95 ?? "-"} | ${g.inter} (${fmt(g.reasons)}) | ${fmt(g.interOut)} | ${fmt(g.cap)} | ${row.rtP50 ?? "-"}/${row.rtP95 ?? "-"} | ${row.maxRisk} | ${fmt(g.sig)} |`);
}
if (jsonOut) writeFileSync(jsonOut, JSON.stringify(rows, null, 1));
