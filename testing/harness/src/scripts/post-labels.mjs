// Posts harness ground-truth labels (source "harness", dev only) for every case of a matrix run through the API,
// authenticated with an API key that carries the scope `labels:harness` (created in the dashboard / API-keys page).
//   AB_HARNESS_LABEL_KEY=ab_... AB_HARNESS_ORG_ID=<org> node post-labels.mjs <reports/ts dir> [--dry-run]
// M3 runs: every link case is labelled by its ground truth (`expected` in raw.jsonl: bots, real-browser humans; the trusted Web Bot Auth agent is a bot in the
// `-botauth-off` scenario because the runner switches `expected` per scenario). Not labelled: verified agents, header-only probes (`ip-*`) and credential-abuse
// runs (no link request). Beacon-forger and the other beacon/conversion data are weak-label sources of the edge, not of the harness.
// Needs the run to have used AB_HARNESS_ORG_ID (events must belong to the key's org). Maps case slug -> request ids via ClickHouse.
import { readFileSync } from "node:fs";
import path from "node:path";
const dir = process.argv.find((a, i) => i >= 2 && !a.startsWith("--"));
const dry = process.argv.includes("--dry-run");
const key = process.env.AB_HARNESS_LABEL_KEY;
if (!dir || (!key && !dry)) throw new Error("usage: AB_HARNESS_LABEL_KEY=... post-labels.mjs <run dir> [--dry-run]");
const rows = readFileSync(path.join(dir, "raw.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
const label = (r) => (r.group === "credential" || r.detectVia === "login" ? null : r.expected === "bot" ? "bot" : r.expected === "human" && !String(r.profileId).startsWith("ip-") ? "human" : null); // verified agents / header-only probes / credential runs are not labelled
const bySlug = new Map(rows.filter((r) => label(r)).map((r) => [r.slug, label(r)]));
const slugs = [...bySlug.keys()];
if (dry) {
  const counts = { bot: 0, human: 0 };
  for (const l of bySlug.values()) counts[l]++;
  console.log(JSON.stringify({ dryRun: true, cases: slugs.length, ...counts }));
  process.exit(0);
}
const ch = async (sql) => (await (await fetch("http://localhost:8123/?user=antibot&password=antibot&default_format=JSONEachRow", { method: "POST", body: sql })).text()).trim().split("\n").filter(Boolean).map((l) => JSON.parse(l));
let posted = 0, failed = 0, missing = 0, skipped = 0;
const post = (e) => fetch("http://localhost:4000/v1/analytics/labels", { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${key}` }, body: JSON.stringify({ requestId: e.request_id, label: bySlug.get(e.slug), source: "harness", note: "matrix ground truth" }) });
for (let i = 0; i < slugs.length; i += 200) {
  const chunk = slugs.slice(i, i + 200);
  const ev = await ch(`select slug, request_id from antibot.decision_events where phase='request' and slug in (${chunk.map((s) => `'${s}'`).join(",")}) group by slug, request_id`);
  const have = new Set(ev.map((e) => e.slug));
  missing += chunk.filter((s) => !have.has(s)).length;
  const done = new Set((await ch(`select distinct request_id from antibot.decision_labels where source='harness' and request_id in (${[...new Set(ev.map((e) => e.request_id))].map((x) => `'${x}'`).join(",")})`)).map((x) => x.request_id));
  for (const e of ev) {
    if (done.has(e.request_id)) { skipped++; continue; } // already labelled by an earlier (partly rate-limited) pass: no duplicate rows
    let res;
    for (let attempt = 0; attempt < 6; attempt++) {
      res = await post(e);
      if (res.status !== 429) break;
      const wait = Number((await res.clone().json().catch(() => ({})))?.error?.details?.retryAfterMs ?? 15000);
      await new Promise((r) => setTimeout(r, wait + 500));
    }
    if (res.status === 201) posted++;
    else failed++;
    if (res.status !== 201 && failed < 3) console.error(res.status, await res.text());
  }
}
console.log(JSON.stringify({ cases: slugs.length, posted, failed, skippedAlreadyLabelled: skipped, casesWithoutEvent: missing }));
