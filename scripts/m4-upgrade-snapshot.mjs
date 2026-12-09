// T-041: snapshot of an isolated stack (project PROJECT only) before / after the M2->M4 upgrade: ClickHouse rows per table, Postgres row counts,
// and the API analytics numbers for a FIXED window. Usage: node scripts/m3-upgrade-snapshot.mjs <out.json> --from <iso> --to <iso>
import { execFileSync } from "node:child_process";
import { writeFileSync } from "node:fs";
const arg = (k, d) => { const i = process.argv.indexOf("--" + k); return i > 0 ? process.argv[i + 1] : d; };
const out = process.argv[2]; const from = arg("from"); const to = arg("to");
// --live: explicit opt-in for the LIVE stack (project antibot, legacy container names); read-only queries only. Default keeps the isolated-port guard.
const LIVE = process.argv.includes("--live");
const PROJECT = process.env.PROJECT ?? "abm4";
const API = process.env.API ?? "http://127.0.0.1:44000", ORIGIN = process.env.ORIGIN ?? "http://localhost:43000", PW = process.env.AB_SEED_PASSWORD;
if (!out || !from || !to || !PW || (!LIVE && new URL(API).port < 40000)) { console.error("usage: out.json --from --to [--live] (+ AB_SEED_PASSWORD; API port >= 40000 unless --live)"); process.exit(2); }
// live mode: docker exec on the container (name antibot-<svc> for legacy infra, else antibot-<svc>-1)
const liveName = (svc) => { const legacy = `${PROJECT}-${svc}`; try { execFileSync("docker", ["inspect", "-f", "{{.Id}}", legacy], { stdio: "ignore" }); return legacy; } catch { return `${PROJECT}-${svc}-1`; } };
const dc = (svc, ...cmd) => LIVE ? execFileSync("docker", ["exec", liveName(svc), ...cmd], { encoding: "utf8" }).trim() : execFileSync("docker", ["compose", "-p", PROJECT, "exec", "-T", svc, ...cmd], { encoding: "utf8" }).trim();
const ch = (q) => dc("clickhouse", "clickhouse-client", "-u", "antibot", "--password", "antibot", "-q", q);
const snap = { from, to, clickhouse: {}, postgres: {}, api: {} };
for (const l of ch("select name, total_rows from system.tables where database='antibot' and engine not like '%View%' order by name").split("\n").filter(Boolean)) { const [n, r] = l.split("\t"); snap.clickhouse[n] = Number(r); }
for (const t of ["users", "orgs", "memberships", "links", "api_keys", "audit_log"]) { try { snap.postgres[t] = Number(dc("postgres", "psql", "-U", "antibot", "-d", "antibot", "-Atc", `select count(*) from ${t}`)); } catch { /* table absent */ } }
snap.postgres.migrations = dc("postgres", "psql", "-U", "antibot", "-d", "antibot", "-Atc", "select count(*) from drizzle.__drizzle_migrations").trim();
try { snap.clickhouse._migrations = ch("select name from antibot._migrations order by name").split("\n"); } catch { try { snap.clickhouse._migrations = ch("show tables from antibot").split("\n"); } catch { /* none */ } }
const lr = await fetch(API + "/v1/auth/login", { method: "POST", headers: { "Content-Type": "application/json", Origin: ORIGIN }, body: JSON.stringify({ email: "demo@antibot.local", password: PW }) });
const cookie = (lr.headers.getSetCookie() ?? []).map((c) => c.split(";")[0]).join("; ");
const get = async (p) => { const r = await fetch(API + "/v1" + p, { headers: { Cookie: cookie } }); return r.ok ? await r.json() : { status: r.status }; };
const w = `from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`;
snap.api.overview = await get(`/analytics/overview?${w}`);
const sig = await get(`/analytics/signals?${w}`);
snap.api.signalsTop10 = Array.isArray(sig) ? sig.slice().sort((a, b) => (b.hits ?? b.count ?? 0) - (a.hits ?? a.count ?? 0)).slice(0, 10) : sig;
const log = await get(`/analytics/decisions?${w}&limit=25`);
snap.api.decisionLogPage1 = (log.items ?? []).map((d) => ({ requestId: d.requestId, action: d.action, risk: d.risk, category: d.category }));
snap.api.decisionLogNext = !!log.nextCursor;
writeFileSync(out, JSON.stringify(snap, null, 2));
console.log(JSON.stringify({ clickhouse: snap.clickhouse, postgres: snap.postgres, overview: snap.api.overview?.totals ?? snap.api.overview }, null, 1));
