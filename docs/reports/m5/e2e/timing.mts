// T-064a step 3: page -> redirect timing from normally launched Edge / Chrome (cold: fresh temp profile per run; warm: one browser, chained hops).
//   npx tsx docs/reports/m5/e2e/timing.mts <out.json> [--flow direct|invisible|pow] [--n 20] [--browsers edge,chrome]
// Method: a local hop server (port 7072) is the destination of every link and answers 302 to the next link of the chain (or 200 at the end).
// Hop latency = time of the destination hit (hop server clock) minus the time of the edge's request-phase decision event for the same slug
// (same host clock, ClickHouse ts). It therefore covers edge decision + (sensor page / PoW page when the flow has one) + redirect + the browser
// following it; it does NOT include browser start-up or the page's own render. Links are created through the API (cookie login with the seed
// password from .env, never printed) and deleted afterwards. Browsers: temp profile, no CDP, closed by PID, profile dir deleted.
import { readFileSync, writeFileSync, mkdtempSync, mkdirSync, copyFileSync, existsSync } from "node:fs";
import { createServer } from "node:http";
import { spawn } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { chromiumArgs, chromiumPrefs, findBrowser, firefoxUserJs, killTree, removeDirRetry, type HumanSpec, type RealBrowser } from "../../../../testing/harness/src/clients/human.ts";

process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
const argv = process.argv.slice(2);
const opt = (k: string, d: string) => argv[argv.indexOf(k) + 1] && argv.includes(k) ? argv[argv.indexOf(k) + 1]! : d;
const OUT = argv.find((a) => a.endsWith(".json")) ?? "timing.json";
const FLOW = opt("--flow", "direct") as "direct" | "invisible" | "pow";
const N = Number(opt("--n", "20"));
// browser ids: edge | chrome | firefox, optional ":h3force" (QUIC forced for localhost:8443, Chromium only)
const BROWSERS = opt("--browsers", "edge,chrome").split(",");
const CHAIN_ONLY = argv.includes("--chain-only"); // HTTP/3 probe: only the warm chain, record the JA4 protocol letter of every hop
const EDGE_HOST = opt("--host", "localhost"); // 127.0.0.1 avoids the IPv6 [::1] UDP attempt of "localhost" (HTTP/3 probe)
const API = "http://localhost:4000/v1", EDGE = `https://${EDGE_HOST}:8443`, HOP_PORT = 7072;
const H = { "content-type": "application/json", origin: "http://localhost:3000" };
const pw = readFileSync(".env", "utf8").match(/^AB_SEED_PASSWORD=(.*)$/m)![1]!.trim();
const login = await fetch(API + "/auth/login", { method: "POST", headers: H, body: JSON.stringify({ email: "demo@antibot.local", password: pw }) });
const cookie = login.headers.getSetCookie().map((c) => c.split(";")[0]).join("; ");
const api = async (m: string, p: string, b?: unknown) => { const r = await fetch(API + p, { method: m, headers: { ...H, cookie }, body: b ? JSON.stringify(b) : undefined }); const t = await r.text(); if (!r.ok) throw new Error(`${m} ${p} ${r.status} ${t.slice(0, 200)}`); return t ? JSON.parse(t) : null; };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const rnd = Math.random().toString(36).slice(2, 6);
// flow -> link protection and simulated IP (pow needs an ambiguous visitor: datacenter test IP makes the edge serve the PoW page)
const PROT = FLOW === "direct" ? { mode: "permissive", challengeType: "none" } : FLOW === "invisible" ? { mode: "balanced", challengeType: "invisible" } : { mode: "strict", challengeType: "pow" };
// pow flow: rotate over the 9 harness datacenter test IPs (aws / gcp / hetzner) so one address does not trip the session-burst rule across 40+ runs
const DC_IPS = ["3.120.0.10", "34.89.0.10", "88.198.0.10", "3.121.4.20", "34.90.4.20", "88.198.4.20", "3.122.8.30", "34.91.8.30", "88.198.8.30"];
const nextIp = (): string => (FLOW === "pow" ? DC_IPS[0]! : "73.158.20.30"); // pinned: rotating the 9 addresses made one machine look like a many-IP device (l4.device.many_ips, a harness artefact) and decoyed 16/20 Edge runs at the sensor

const hits: { chain: string; k: number; t: number }[] = [];
const chains = new Map<string, string[]>();
const srv = createServer((req, res) => {
  const m = /^\/hop\/([^/]+)\/(\d+)/.exec(req.url ?? "");
  if (!m) { res.writeHead(404).end(); return; }
  const chain = m[1]!, k = Number(m[2]);
  hits.push({ chain, k, t: Date.now() });
  const slugs = chains.get(chain) ?? [];
  if (k + 1 < slugs.length) res.writeHead(302, { location: `${EDGE}/${slugs[k + 1]}` }).end();
  else res.writeHead(200, { "content-type": "text/html" }).end("<h1>done</h1>");
});
await new Promise<void>((r) => srv.listen(HOP_PORT, "127.0.0.1", r));

const linkIds: string[] = [];
async function mkChain(name: string, len: number): Promise<string[]> {
  const slugs: string[] = [];
  for (let k = 0; k < len; k++) {
    const slug = `tm${name}${rnd}${k}`;
    const l = await api("POST", "/links", { slug, destinationUrl: `http://localhost:${HOP_PORT}/hop/${name}/${k}`, protection: { ...PROT, botAction: "decoy", decoyUrl: `http://localhost:${HOP_PORT}/decoy/${name}/${k}` } });
    linkIds.push(l.id); slugs.push(slug);
  }
  chains.set(name, slugs);
  return slugs;
}
// pow flow: a strict datacenter human is sometimes decoyed (sensor phase), which flags the IP for 24 h and cascades; scripts/matrix-prep.sh (the sanctioned
// harness-state cleaner, key by key) runs before every pow case so every run starts without flags.
import { spawnSync } from "node:child_process";
const cleanFlags = (): void => { if (FLOW === "pow") spawnSync("bash", ["scripts/matrix-prep.sh", "--allow-live", "--no-restart"], { stdio: "ignore" }); };
async function runBrowser(bid: string, slugs: string[], waitMs: number): Promise<void> {
  cleanFlags();
  const [b0, variant] = bid.split(":");
  const b = b0 as RealBrowser;
  const exe = findBrowser(b)!;
  const dir = mkdtempSync(join(tmpdir(), `ab-harness-${b}-`));
  const url = `${EDGE}/__ab/dev/as-ip?ip=${nextIp()}&next=${encodeURIComponent("/" + slugs[0])}`;
  const spec: HumanSpec = { browser: b, ...(variant === "h3force" ? { forceQuic: `${EDGE_HOST}:8443` } : {}) };
  let args: string[];
  if (b === "firefox") {
    writeFileSync(join(dir, "user.js"), firefoxUserJs(spec));
    const nss = process.env["AB_HARNESS_FF_NSS"];
    if (nss) for (const f of ["cert9.db", "key4.db", "pkcs11.txt"]) if (existsSync(join(nss, f))) copyFileSync(join(nss, f), join(dir, f));
    args = ["-profile", dir, "-no-remote", "-new-instance", "-new-window", url];
  } else {
    mkdirSync(join(dir, "Default"), { recursive: true });
    writeFileSync(join(dir, "Default", "Preferences"), JSON.stringify(chromiumPrefs(spec)));
    args = chromiumArgs(spec, dir, url);
  }
  const child = spawn(exe, args, { stdio: "ignore" });
  try {
    const chain = [...chains.entries()].find(([, v]) => v === slugs)![0];
    const t0 = Date.now();
    while (Date.now() - t0 < waitMs && !hits.some((h) => h.chain === chain && h.k === slugs.length - 1)) await sleep(150);
  } finally { await killTree(child.pid, dir); await removeDirRetry(dir); }
}
const ch = async (sql: string) => (await (await fetch("http://localhost:8123/?user=antibot&password=antibot&default_format=JSONEachRow", { method: "POST", body: sql })).text()).trim().split("\n").filter(Boolean).map((l) => JSON.parse(l));
const pct = (a: number[], p: number) => { const s = [...a].sort((x, y) => x - y); return s.length ? s[Math.min(s.length - 1, Math.floor(p * s.length))]! : null; };

const result: Record<string, unknown> = { date: new Date().toISOString(), flow: FLOW, n: N, method: "see header of timing.mts", browsers: {} };
try {
  for (const b of BROWSERS) {
    if (!findBrowser(b.split(":")[0] as RealBrowser)) { (result["browsers"] as Record<string, unknown>)[b] = { skipped: "not installed" }; continue; }
    const tag = b.replace(/\W/g, "");
    // cold: N fresh browsers, one link each
    const coldSlugs: string[] = [], coldChain: string[] = [];
    const nCold = CHAIN_ONLY ? 0 : N;
    for (let i = 0; i < nCold; i++) { const name = `c${tag}${i}`; const s = await mkChain(name, 1); coldSlugs.push(s[0]!); coldChain.push(name); }
    await sleep(2500); // edge link cache
    for (let i = 0; i < nCold; i++) await runBrowser(b, chains.get(coldChain[i]!)!, 25000);
    // warm: 2 browsers, chain of N/2+1 hops (chain-only: 1 browser, N hops); hop 0 of each chain is cold and excluded
    const per = CHAIN_ONLY ? N : Math.ceil(N / 2) + 1, warmNames: string[] = [];
    for (let j = 0; j < (CHAIN_ONLY ? 1 : 2); j++) { const name = `w${tag}${j}`; await mkChain(name, per); warmNames.push(name); }
    await sleep(2500);
    for (const name of warmNames) await runBrowser(b, chains.get(name)!, 60000);
    await sleep(6000); // ingest lag
    const all = [...coldChain, ...warmNames].flatMap((n) => chains.get(n)!);
    const ev: { slug: string; ts: string; action: string; ja4: string }[] = [];
    for (let i = 0; i < all.length; i += 200) ev.push(...await ch(`select slug, toString(min(ts)) ts, any(action) action, any(ja4) ja4 from antibot.decision_events where phase='request' and slug in (${all.slice(i, i + 200).map((s) => `'${s}'`).join(",")}) group by slug`));
    const tsOf = new Map(ev.map((e) => [e.slug, Date.parse(e.ts.replace(" ", "T") + "Z")]));
    const lat = (names: string[], skip0: boolean): number[] => names.flatMap((n) => (chains.get(n) ?? []).map((slug, k) => ({ slug, k })).filter(({ k }) => !(skip0 && k === 0)).map(({ slug, k }) => { const h = hits.find((x) => x.chain === n && x.k === k); const t = tsOf.get(slug); return h && t ? h.t - t : NaN; }).filter((x) => Number.isFinite(x) && x >= 0 && x < 60000));
    const cold = lat(coldChain, false).length ? lat(coldChain, false) : [], warm = lat(warmNames, true);
    const actions = Object.fromEntries([...new Set(ev.map((e) => e.action))].map((a) => [a, ev.filter((e) => e.action === a).length]));
    (result["browsers"] as Record<string, unknown>)[b] = { cold: { n: cold.length, p50: pct(cold, 0.5), p95: pct(cold, 0.95), min: Math.min(...cold), max: Math.max(...cold), samples: cold }, warm: { n: warm.length, p50: pct(warm, 0.5), p95: pct(warm, 0.95), min: Math.min(...warm), max: Math.max(...warm), samples: warm }, requestPhaseActions: actions, protoPerWarmHop: warmNames.map((n) => chains.get(n)!.map((sl) => (ev.find((e) => e.slug === sl)?.ja4 ?? "?")[0] ?? "?").join("")) };
    console.log(b, JSON.stringify({ cold: { n: cold.length, p50: pct(cold, 0.5), p95: pct(cold, 0.95) }, warm: { n: warm.length, p50: pct(warm, 0.5), p95: pct(warm, 0.95) }, actions }));
  }
} finally {
  srv.close();
  for (const id of linkIds) await api("DELETE", `/links/${id}`).catch(() => {});
  writeFileSync(OUT, JSON.stringify(result, null, 1));
}
