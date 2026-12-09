// M2 sensor timing / false-positive driver (T-027b): normally launched Edge / Chrome (temp profile, no automation flags)
// against an ISOLATED edge stack. Per launch: one COLD navigation (new process + profile) and `--warm` WARM navigations (same
// running instance, same profile, a new link and a new simulated IP so no clearance cookie skips the sensor page).
//   node testing/harness/src/scripts/m2-timing.mjs --edge https://localhost:28443 --redis redis://localhost:26379/11 \
//        --browser edge --launches 20 --warm 1 [--mode balanced] [--out file.jsonl]
// Needs AB_ENV=dev, AB_DEV_TRUST_TEST_HEADERS=1, AB_DEV_DEBUG=1 on the edge. Links are created straight in Redis and removed at the end.
// Launch flags are EXACTLY the harness' `chromiumArgs` for a default human (see testing/harness/src/clients/human.ts):
//   --user-data-dir=<tmp> --no-first-run --no-default-browser-check --ignore-certificate-errors --window-size=1100,720
//   --window-position=20,20 --new-window <url>   (+ Default/Preferences {"browser":{"has_seen_welcome_page":true}})
import { spawn, spawnSync } from "node:child_process";
import { createServer } from "node:http";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync, appendFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import https from "node:https";
import { Redis } from "ioredis";

const arg = (k, d) => { const i = process.argv.indexOf("--" + k); return i > 0 ? process.argv[i + 1] : d; };
const EDGE = arg("edge", "https://localhost:28443");
const REDIS = arg("redis", "redis://localhost:26379/11");
const BROWSER = arg("browser", "edge");
const LAUNCHES = Number(arg("launches", "5"));
const WARM = Number(arg("warm", "1"));
const MODE = arg("mode", "balanced");
const OUT = arg("out", "");
const NOJS = process.argv.includes("--nojs"); // JavaScript disabled exactly like the harness `nojs` variant (profile pref + --blink-settings)
const OUT_PORT = Number(arg("outcome-port", "27070"));
const FLAGSET = arg("flags", "harness"); // harness | spki:<b64> (T-027a: --ignore-certificate-errors-spki-list instead)
const EXE = { edge: "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe", chrome: "C:/Program Files/Google/Chrome/Application/chrome.exe" }[BROWSER];
const IPS = ["85.4.0.10", "85.4.4.20", "87.150.0.10", "87.150.4.20", "90.84.0.10", "90.84.4.20", "73.158.0.10", "73.158.4.20"];

const rdb = new Redis(REDIS);
const hits = [];
const srv = createServer((q, r) => { hits.push({ path: q.url, t: Date.now() }); r.setHeader("content-type", "text/html"); r.end("<html><body>landed</body></html>"); });
await new Promise((res) => srv.listen(OUT_PORT, "127.0.0.1", res));
const created = [];
const agent = new https.Agent({ rejectUnauthorized: false });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const getJson = (path) => new Promise((res, rej) => { https.get(EDGE + path, { agent }, (r) => { let b = ""; r.on("data", (d) => (b += d)); r.on("end", () => { try { res(JSON.parse(b)); } catch (e) { rej(e); } }); }).on("error", rej); });

async function makeLink(slug) {
  const id = randomUUID();
  const base = `http://localhost:${OUT_PORT}`;
  const cfg = { v: 1, id, orgId: "t027b-org", host: "_default", slug, destinationUrl: `${base}/dest/${slug}`, status: "active",
    protection: { mode: MODE, challengeType: "invisible", botAction: "decoy", decoyUrl: `${base}/decoy/${slug}` },
    targeting: [], geoFence: null, expiresAt: null, clickCap: null, paramMode: "destination_wins", appendParams: null, fallbackUrl: null, orgDefaultDecoyUrl: null, updatedAt: new Date().toISOString() };
  await rdb.set(`ab:link:_default:${slug}`, JSON.stringify(cfg));
  await rdb.set(`ab:linkid:${id}`, `_default:${slug}`);
  await rdb.incr("ab:config:version");
  await rdb.publish("ab:config:events", JSON.stringify({ type: "link.upsert", host: "_default", slug, linkId: id, orgId: "t027b-org" }));
  created.push({ slug, id });
  await sleep(150);
}
const startUrl = (slug, ip) => `${EDGE}/__ab/dev/as-ip?ip=${encodeURIComponent(ip)}&next=${encodeURIComponent("/" + slug)}`;
const flags = (dir) => FLAGSET.startsWith("spki:")
  ? [`--user-data-dir=${dir}`, "--no-first-run", "--no-default-browser-check", "--new-window", "--window-size=900,700", `--ignore-certificate-errors-spki-list=${FLAGSET.slice(5)}`]
  : [`--user-data-dir=${dir}`, "--no-first-run", "--no-default-browser-check", "--ignore-certificate-errors", "--window-size=1100,720", "--window-position=20,20", "--new-window", ...(NOJS ? ["--blink-settings=scriptEnabled=false"] : [])];
async function waitHit(slug, t0, ms = 30000) {
  while (Date.now() - t0 < ms) {
    const h = hits.find((x) => x.t >= t0 - 1 && x.path.split("?")[0].endsWith("/" + slug));
    if (h) return h;
    await sleep(50);
  }
  return null;
}
function killTree(p, dir) {
  try { spawnSync("taskkill", ["/PID", String(p.pid), "/T", "/F"], { stdio: "ignore" }); } catch { /* ignore */ }
  spawnSync("powershell", ["-NoProfile", "-NonInteractive", "-Command", "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*" + dir + "*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"], { stdio: "ignore" });
}
let lastIp = "";
async function caseRun(kind, spawnFn) {
  const slug = `t27b-${randomUUID().slice(0, 8)}`;
  let ip = IPS[Math.floor(Math.random() * IPS.length)];
  if (ip === lastIp) ip = IPS[(IPS.indexOf(ip) + 1) % IPS.length]; // a repeated IP would reuse the clearance cookie and skip the sensor
  lastIp = ip;
  await makeLink(slug);
  const t0 = Date.now();
  spawnFn(startUrl(slug, ip));
  const h = await waitHit(slug, t0);
  await sleep(700);
  const ds = (await getJson(`/__ab/dev/decisions?slug=${slug}&limit=10`)).reverse();
  const req = ds.find((d) => d.phase !== "sensor");
  const sen = ds.find((d) => d.phase === "sensor");
  const r = {
    kind, browser: BROWSER, slug, outcome: h ? h.path.split("/")[1] : "none",
    spawnToHit: h ? h.t - t0 : null,
    pageToRedirect: h && req ? h.t - Date.parse(req.ts) : null,
    reqAction: req?.action, reqOutcome: req?.outcome, reqRisk: req && Math.round(req.risk * 10) / 10,
    risk: sen && Math.round(sen.risk * 10) / 10, sensorMs: sen?.sensorMs, dh: sen?.deviceHash ? "y" : "",
    signals: (sen?.signals ?? req?.signals ?? []).map((s) => `${s.id}:${Math.round(s.points * 100) / 100}${s.detail && /headless|cdp/i.test(s.id) ? "[" + s.detail + "]" : ""}`),
    degraded: sen?.degraded ?? req?.degraded, perf: sen?.perf,
  };
  if (OUT) appendFileSync(OUT, JSON.stringify(r) + "\n");
  console.log(JSON.stringify(r));
  return r;
}
const all = [];
try {
  for (let i = 0; i < LAUNCHES; i++) {
    const dir = mkdtempSync(join(tmpdir(), "ab-t27b-"));
    mkdirSync(join(dir, "Default"), { recursive: true });
    writeFileSync(join(dir, "Default", "Preferences"), JSON.stringify({ browser: { has_seen_welcome_page: true }, ...(NOJS ? { profile: { default_content_setting_values: { javascript: 2 } } } : {}) }));
    let main;
    all.push(await caseRun("cold", (url) => { main = spawn(EXE, [...flags(dir), url], { stdio: "ignore" }); }));
    for (let w = 0; w < WARM; w++) {
      await sleep(1500);
      all.push(await caseRun("warm", (url) => { spawn(EXE, [`--user-data-dir=${dir}`, ...(FLAGSET.startsWith("spki:") ? [`--ignore-certificate-errors-spki-list=${FLAGSET.slice(5)}`] : ["--ignore-certificate-errors"]), url], { stdio: "ignore" }); }));
    }
    killTree(main, dir);
    await sleep(1500);
    for (let k = 0; k < 10; k++) { try { rmSync(dir, { recursive: true, force: true }); break; } catch { await sleep(500); } }
  }
} finally {
  for (const c of created) { await rdb.del(`ab:link:_default:${c.slug}`, `ab:linkid:${c.id}`); await rdb.publish("ab:config:events", JSON.stringify({ type: "link.delete", host: "_default", slug: c.slug, linkId: c.id, orgId: "t027b-org" })); }
  rdb.disconnect();
  srv.close();
}
const q = (a, p) => { const s = a.filter((x) => x != null).sort((x, y) => x - y); return s.length ? s[Math.min(s.length - 1, Math.floor(p * s.length))] : null; };
for (const kind of ["cold", "warm"]) {
  const k = all.filter((x) => x.kind === kind);
  const fire = {};
  for (const x of k) for (const s of x.signals) { const id = s.split(":")[0]; fire[id] = (fire[id] || 0) + 1; }
  console.log(JSON.stringify({ SUMMARY: kind, n: k.length, dest: k.filter((x) => x.outcome === "dest").length, decoy: k.filter((x) => x.outcome === "decoy").length, none: k.filter((x) => x.outcome === "none").length,
    p50: q(k.map((x) => x.pageToRedirect), 0.5), p95: q(k.map((x) => x.pageToRedirect), 0.95), sensorMsP50: q(k.map((x) => x.sensorMs), 0.5), noDeviceHash: k.filter((x) => !x.dh).length, signalCounts: fire }));
}
process.exit(0);
