// M2 end-to-end driver (T-027a): drives real browsers / HTTP clients through the two-phase sensor flow against an
// ISOLATED edge stack and prints the evidence (dev decisions, outcome-server hits).
//   node scripts/m2-e2e.mjs --edge https://localhost:28443 --redis redis://localhost:26379/0 --step edge|bots|nojs|stun|all
// Needs AB_ENV=dev AB_DEV_DEBUG=1 on the edge. Links are created straight in Redis and removed at the end.
// Browsers: a normally launched Edge (temp --user-data-dir, no automation flags), killed + profile deleted afterwards.
import { spawn, spawnSync } from "node:child_process";
import { createServer } from "node:http";
import { mkdtempSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import https from "node:https";
import { Redis } from "ioredis";

const arg = (k, d) => { const i = process.argv.indexOf("--" + k); return i > 0 ? process.argv[i + 1] : d; };
const EDGE = arg("edge", "https://localhost:28443");
const REDIS = arg("redis", "redis://localhost:26379/0");
const STEP = arg("step", "all");
const OUT_PORT = Number(arg("outcome-port", "27070"));
const SPKI = arg("spki", ""); // base64 sha256 SPKI of the dev CA (the CA is not in the OS store): --ignore-certificate-errors-spki-list, not an automation flag
const EDGE_EXE = arg("edge-exe", "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe");
const rdb = new Redis(REDIS);
const hits = [];
const WARM = arg("warm", "1") === "1";
const warmUrl = (to) => `http://127.0.0.1:${OUT_PORT}/warm?to=${encodeURIComponent(to)}`;
const srv = createServer((q, r) => {
  if (q.url.startsWith("/warm")) { // pre-initialise WebRTC in a cold browser process (the first RTCPeerConnection costs seconds on this host), then go to the link
    const to = new URL(q.url, "http://x").searchParams.get("to");
    r.setHeader("content-type", "text/html");
    r.end(`<html><body>warm<script>try{new RTCPeerConnection({iceServers:[]}).close()}catch(e){}location.replace(${JSON.stringify(to)})</script></body></html>`);
    return;
  }
  hits.push({ path: q.url, t: Date.now() }); r.setHeader("content-type", "text/html"); r.end("<html><body>landed</body></html>"); });
await new Promise((res) => srv.listen(OUT_PORT, "127.0.0.1", res));
const created = [];
const agent = new https.Agent({ rejectUnauthorized: false });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function getJson(path) {
  return new Promise((res, rej) => {
    https.get(EDGE + path, { agent }, (r) => { let b = ""; r.on("data", (d) => (b += d)); r.on("end", () => { try { res(JSON.parse(b)); } catch (e) { rej(e); } }); }).on("error", rej);
  });
}
async function makeLink(slug, mode, extra = {}) {
  const id = randomUUID();
  const base = `http://localhost:${OUT_PORT}`;
  const cfg = { v: 1, id, orgId: "e2e-org", host: "_default", slug, destinationUrl: `${base}/dest/${slug}`, status: "active",
    protection: { mode, challengeType: "invisible", botAction: "decoy", decoyUrl: `${base}/decoy/${slug}`, ...extra },
    targeting: [], geoFence: null, expiresAt: null, clickCap: null, paramMode: "destination_wins", appendParams: null, fallbackUrl: null, orgDefaultDecoyUrl: null, updatedAt: new Date().toISOString() };
  await rdb.set(`ab:link:_default:${slug}`, JSON.stringify(cfg));
  await rdb.set(`ab:linkid:${id}`, `_default:${slug}`);
  await rdb.incr("ab:config:version");
  await rdb.publish("ab:config:events", JSON.stringify({ type: "link.upsert", host: "_default", slug, linkId: id, orgId: "e2e-org" }));
  created.push({ slug, id });
  return cfg;
}
async function waitHit(slug, ms = 25000) {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) {
    const h = hits.find((x) => x.path.includes(`/${slug}`) && x.t >= t0 - 1);
    if (h) return h;
    await sleep(100);
  }
  return null;
}
const outcomeOf = (slug, since) => { const h = hits.filter((x) => x.path.split("?")[0].endsWith(`/${slug}`) && x.t >= since).at(-1); return h ? h.path.split("/")[1] : "none"; };
async function decisions(slug) {
  const arr = await getJson(`/__ab/dev/decisions?slug=${slug}&limit=20`);
  return arr.map((d) => ({ phase: d.phase, action: d.action, outcome: d.outcome, risk: Math.round(d.risk * 10) / 10, cat: d.category, rid: d.requestId, dh: d.deviceHash ? d.deviceHash.slice(0, 8) + "..." : "", sensorMs: d.sensorMs,
    signals: (d.signals || []).slice(0, 12).map((s) => `${s.id}:${Math.round(s.points * 100) / 100}`), degraded: d.degraded }));
}
function startEdgeBrowser(url, profile, extra = []) {
  const p = spawn(EDGE_EXE, [`--user-data-dir=${profile}`, "--no-first-run", "--no-default-browser-check", "--new-window", "--window-size=900,700", ...(SPKI ? [`--ignore-certificate-errors-spki-list=${SPKI}`] : []), ...extra, WARM ? warmUrl(url) : url], { stdio: "ignore", detached: false });
  return p;
}
function killTree(p) { try { spawnSync("taskkill", ["/PID", String(p.pid), "/T", "/F"], { stdio: "ignore" }); } catch { /* ignore */ } }
async function browserRun(label, slug, url, { extra = [], second = false, keep = false } = {}) {
  const profile = mkdtempSync(join(tmpdir(), "ab-e2e-"));
  const t0 = Date.now();
  const p = startEdgeBrowser(url, profile, extra);
  const h = await waitHit(slug);
  const out = { label, outcome: h ? outcomeOf(slug, t0) : "none", ms: h ? h.t - t0 : null };
  if (second && h) {
    await sleep(1500);
    const t1 = Date.now();
    spawn(EDGE_EXE, [`--user-data-dir=${profile}`, ...(SPKI ? [`--ignore-certificate-errors-spki-list=${SPKI}`] : []), url], { stdio: "ignore" }); // reuses the running instance
    const h2 = await waitHit(slug, 15000 + 0).then(() => null);
    void h2;
    await sleep(6000);
    out.secondOutcome = outcomeOf(slug, t1);
  }
  killTree(p);
  await sleep(1500);
  try { rmSync(profile, { recursive: true, force: true }); } catch { /* ignore */ }
  void keep;
  return out;
}
const show = (x) => console.log(JSON.stringify(x, null, 1));

async function stepEdge() {
  for (const mode of ["balanced", "strict"]) {
    const slug = `e2e-edge-${mode}-${Date.now() % 100000}`;
    await makeLink(slug, mode);
    const r = await browserRun(`edge-${mode}`, slug, `${arg("nav", EDGE)}/${slug}?utm=e2e`, { second: true });
    await sleep(1500);
    show({ step: "edge", mode, slug, run: r, decisions: await decisions(slug) });
  }
}
async function stepNoJS() {
  const slug = `e2e-nojs-${Date.now() % 100000}`;
  await makeLink(slug, "balanced");
  const r = await browserRun("edge-nojs", slug, `${EDGE}/${slug}`, { extra: ["--blink-settings=scriptEnabled=false", "--disable-javascript"] });
  await sleep(1500);
  show({ step: "nojs", slug, run: r, decisions: await decisions(slug) });
}
async function stepBots() {
  const slug = `e2e-bots-${Date.now() % 100000}`;
  await makeLink(slug, "balanced");
  // curl
  const c = spawnSync("curl.exe", ["-sk", "-o", "NUL", "-D", "-", `${EDGE}/${slug}`], { encoding: "utf8" });
  show({ step: "curl", head: c.stdout.split("\n").slice(0, 3).join(" | ") });
  // playwright headless chromium
  try {
    const { chromium } = await import("playwright");
    let b;
    try { b = await chromium.launch({ headless: true }); } catch { b = await chromium.launch({ headless: true, channel: "msedge" }); }
    const ver = b.version();
    const ua = `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${ver} Safari/537.36`; // drop "HeadlessChrome" so phase 1 passes and the sensor decides
    const pg = await (await b.newContext({ ignoreHTTPSErrors: true, userAgent: ua })).newPage();
    const t0 = Date.now();
    await pg.goto(`${arg("nav", EDGE)}/${slug}`, { waitUntil: "load" }).catch(() => {});
    await sleep(3000);
    show({ step: "playwright-headless", outcome: outcomeOf(slug, t0), url: pg.url() });
    await b.close();
  } catch (e) { show({ step: "playwright-headless", error: String(e) }); }
  // Playwright driving a headed Edge (no HeadlessChrome tell): phase 1 passes, the sensor phase must veto (navigator.webdriver)
  try {
    const { chromium } = await import("playwright");
    const b = await chromium.launch({ headless: false, channel: "msedge" });
    const pg = await (await b.newContext({ ignoreHTTPSErrors: true })).newPage();
    const t0 = Date.now();
    await pg.goto(WARM ? warmUrl(`${arg("nav", EDGE)}/${slug}`) : `${arg("nav", EDGE)}/${slug}`, { waitUntil: "load" }).catch(() => {});
    await sleep(6000);
    show({ step: "playwright-edge-headed", outcome: outcomeOf(slug, t0), url: pg.url() });
    await b.close();
  } catch (e) { show({ step: "playwright-edge-headed", error: String(e) }); }
  // curl_cffi
  const py = arg("python", "testing/harness/.venv/Scripts/python.exe");
  if (existsSync(py)) {
    const r = spawnSync(py, ["-c", `import curl_cffi.requests as r\nx=r.get("${EDGE}/${slug}",impersonate="chrome",verify=False,allow_redirects=False)\nprint(x.status_code, x.headers.get("location"), len(x.text))`], { encoding: "utf8" });
    show({ step: "curl_cffi", out: (r.stdout || r.stderr).trim().slice(0, 300) });
  }
  await sleep(1500);
  show({ step: "bots-decisions", slug, decisions: await decisions(slug) });
}
try {
  if (STEP === "edge" || STEP === "all") await stepEdge();
  if (STEP === "bots" || STEP === "all") await stepBots();
  if (STEP === "nojs" || STEP === "all") await stepNoJS();
} finally {
  for (const c of created) { await rdb.del(`ab:link:_default:${c.slug}`, `ab:linkid:${c.id}`); await rdb.publish("ab:config:events", JSON.stringify({ type: "link.delete", host: "_default", slug: c.slug, linkId: c.id, orgId: "e2e-org" })); }
  rdb.disconnect();
  srv.close();
}
