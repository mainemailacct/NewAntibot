// T-064a step 2: per harness case of the h3alt / h3force / Firefox runs: which protocol did the edge see (JA4 first char: t = TCP, q = QUIC), l1.quic.* signals,
// and (Chromium) what the NetLog says (QUIC session events, Alt-Svc seen).
//   node docs/reports/m5/e2e/h3-analyze.mjs <matrix.json> [<netlog dir>]
import { readFileSync, existsSync } from "node:fs";
import { join } from "node:path";
const recs = JSON.parse(readFileSync(process.argv[2], "utf8")).records;
const nl = process.argv[3];
const ch = async (sql) => (await (await fetch("http://localhost:8123/?user=antibot&password=antibot&default_format=JSONEachRow", { method: "POST", body: sql })).text()).trim().split("\n").filter(Boolean).map((l) => JSON.parse(l));
const ev = await ch(`select slug, phase, ja4, toString(ts) ts, arrayMap(s -> s.id, signals) ids, features from antibot.decision_events where slug in (${recs.map((r) => `'${r.slug}'`).join(",")}) order by ts`);
const out = {};
for (const r of recs) {
  const g = out[r.profileId] ??= { runs: 0, withQuic: 0, withTcp: 0, ja4: {}, quicSignals: {}, netlog: { files: 0, quicSession: 0, altSvc: 0, h3: 0 } };
  g.runs++;
  const es = ev.filter((e) => e.slug === r.slug);
  const protos = new Set(es.map((e) => (e.ja4 ?? "")[0] || "?"));
  if (protos.has("q")) g.withQuic++;
  if (protos.has("t")) g.withTcp++;
  for (const e of es) { const k = `${e.phase}:${(e.ja4 ?? "")[0] || "?"}`; g.ja4[k] = (g.ja4[k] ?? 0) + 1; for (const id of e.ids) if (id.startsWith("l1.quic")) g.quicSignals[id] = (g.quicSignals[id] ?? 0) + 1; }
  const f = nl && join(nl, `${r.slug}.json`);
  if (f && existsSync(f)) {
    const t = readFileSync(f, "utf8");
    g.netlog.files++;
    if (/QUIC_SESSION/.test(t)) g.netlog.quicSession++;
    if (/alt-svc/i.test(t)) g.netlog.altSvc++;
    if (/"h3"|h3-/.test(t)) g.netlog.h3++;
  }
}
console.log(JSON.stringify(out, null, 1));
