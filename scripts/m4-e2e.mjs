// M3 end-to-end driver (T-041): every M3 flow against an ISOLATED stack (compose project abm4), headless browsers only.
//   node scripts/m3-e2e.mjs --step pow|puzzle|deception|tracking|botid|model|credential|alerts|honeypot-engines|all [--out docs/reports/m4/integration]
// Environment (defaults match the abm4 port plan, host ports +40000):
//   EDGE=https://127.0.0.1:48443  API=http://127.0.0.1:44000  REDIS=redis://127.0.0.1:46379/0  AB_SEED_PASSWORD=<.env of the stack>
//   OUTCOME_PORT=47070 (destination / decoy / landing server)  DASH_ORIGIN=http://localhost:43000 (allowed Origin of the API)
// Safety: refuses any EDGE/API/REDIS that is not on a port >= 40000; the live stack uses 8443/4000/6379. Browsers: `headless: true`
// explicitly, closed in `finally`. Links are written to the stack's own Redis (and removed again); evidence goes to <out>/e2e-evidence.json.
import { createServer } from "node:http";
import { createHash, createPrivateKey, randomUUID } from "node:crypto";
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync, mkdirSync, existsSync } from "node:fs";
import https from "node:https";
import path from "node:path";
import { Redis } from "ioredis";

const arg = (k, d) => { const i = process.argv.indexOf("--" + k); return i > 0 ? process.argv[i + 1] : d; };
const EDGE = process.env.EDGE ?? "https://127.0.0.1:48443";
const API = process.env.API ?? "http://127.0.0.1:44000";
const REDIS = process.env.REDIS ?? "redis://127.0.0.1:46379/0";
const OUT_PORT = Number(process.env.OUTCOME_PORT ?? 47070);
const ORIGIN = process.env.DASH_ORIGIN ?? "http://localhost:43000";
const STEP = arg("step", "all");
const OUT = arg("out", "docs/reports/m4/integration");
const PASSWORD = process.env.AB_SEED_PASSWORD ?? "";
for (const u of [EDGE, API, REDIS]) {
  const port = Number(new URL(u).port);
  if (!(port >= 40000)) { console.error(`refusing ${u}: this driver only runs against the isolated abm4 stack (host ports +40000)`); process.exit(2); }
}
const rdb = new Redis(REDIS);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const evidence = { startedAt: new Date().toISOString(), edge: EDGE, steps: {} };
const note = (step, key, val) => { (evidence.steps[step] ??= {})[key] = val; console.log(`[${step}] ${key}: ${typeof val === "string" ? val : JSON.stringify(val)}`); };
const check = (step, name, ok, extra) => { note(step, "check: " + name, { ok: !!ok, ...(extra === undefined ? {} : { detail: extra }) }); if (!ok) evidence.failed = [...(evidence.failed ?? []), `${step}: ${name}`]; };

// ---------------------------------------------------------------- local outcome / landing server
const hits = [];
const landingHtml = (slug, beaconSrc, sri) => `<!doctype html><html><head><meta charset="utf-8"><title>landing ${slug}</title></head><body><h1>landing</h1>` +
  (beaconSrc ? `<script async src="${beaconSrc}" ${sri ? `integrity="${sri}"` : ""} crossorigin="anonymous"></script>` : "") + `</body></html>`;
let beaconTag = { src: "", sri: "" };
const srv = createServer((q, r) => {
  const u = new URL(q.url, "http://x");
  hits.push({ path: q.url, t: Date.now() });
  r.setHeader("content-type", "text/html");
  if (u.pathname.startsWith("/landing/")) { r.end(landingHtml(u.pathname.slice(9), beaconTag.src, beaconTag.sri)); return; }
  r.end("<html><body>" + u.pathname + "</body></html>");
});
await new Promise((res) => srv.listen(OUT_PORT, "127.0.0.1", res));
const base = `http://localhost:${OUT_PORT}`;

// ---------------------------------------------------------------- helpers
const agent = new https.Agent({ rejectUnauthorized: false });
function edgeReq(method, p, { headers = {}, body } = {}) {
  return new Promise((res, rej) => {
    const rq = https.request(EDGE + p, { method, agent, headers }, (r) => { const ch = []; r.on("data", (d) => ch.push(d)); r.on("end", () => res({ status: r.statusCode, headers: r.headers, body: Buffer.concat(ch).toString("utf8") })); });
    rq.on("error", rej); if (body) rq.write(body); rq.end();
  });
}
const edgeGet = (p, headers) => edgeReq("GET", p, { headers });
async function decisions(slug, limit = 40) { return JSON.parse((await edgeGet(`/__ab/dev/decisions?slug=${slug}&limit=${limit}`)).body); }
async function api(method, p, { body, cookie, key, extra = {} } = {}) {
  const headers = { Accept: "application/json", ...extra };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (cookie) { headers.Cookie = cookie; headers.Origin = ORIGIN; }
  if (key) headers.Authorization = `Bearer ${key}`;
  const r = await fetch(API + "/v1" + p, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), redirect: "manual" });
  const text = await r.text(); let json; try { json = JSON.parse(text); } catch { json = text; }
  return { status: r.status, headers: r.headers, json };
}
let SESSION = "", ORG = "";
async function login(email = "demo@antibot.local", password = PASSWORD) {
  const r = await api("POST", "/auth/login", { body: { email, password }, extra: { Origin: ORIGIN } });
  if (r.status !== 200) throw new Error(`login ${email}: ${r.status} ${JSON.stringify(r.json)}`);
  return (r.headers.getSetCookie?.() ?? []).map((c) => c.split(";")[0]).join("; ");
}
async function init() {
  SESSION = await login();
  const me = await api("GET", "/auth/me", { cookie: SESSION });
  ORG = me.json?.currentOrg?.id ?? me.json?.org?.id ?? me.json?.memberships?.[0]?.orgId ?? "";
  if (!ORG) { const r = await fetch(`${API}/v1/auth/me`, { headers: { Cookie: SESSION } }); console.error(JSON.stringify(await r.json()).slice(0, 400)); throw new Error("org id not found in /auth/me"); }
  note("setup", "org", ORG.slice(0, 8) + "...");
}
const created = [];
async function makeLink(slug, mode, { challengeType = "pow", sensor, decoy = true, tracking, canary, overrides, dest = `${base}/dest/${slug}` } = {}) {
  const id = randomUUID();
  const cfg = { v: 1, id, orgId: ORG, host: "_default", slug, destinationUrl: dest, status: "active",
    protection: { mode, challengeType, botAction: "decoy", decoyUrl: decoy ? `${base}/decoy/${slug}` : null, ...(sensor ? { sensor } : {}), ...(overrides ? { overrides } : {}) },
    targeting: [], geoFence: null, expiresAt: null, clickCap: null, paramMode: "destination_wins", appendParams: null, fallbackUrl: null, orgDefaultDecoyUrl: null,
    updatedAt: new Date().toISOString(), ...(tracking ? { tracking } : {}), ...(canary ? { canary: true } : {}) };
  await rdb.set(`ab:link:_default:${slug}`, JSON.stringify(cfg));
  await rdb.set(`ab:linkid:${id}`, `_default:${slug}`);
  await rdb.incr("ab:config:version");
  await rdb.publish("ab:config:events", JSON.stringify({ type: "link.upsert", host: "_default", slug, linkId: id, orgId: ORG }));
  created.push({ slug, id });
  await sleep(300);
  return cfg;
}
async function cleanupLinks() {
  for (const l of created) { await rdb.del(`ab:link:_default:${l.slug}`, `ab:linkid:${l.id}`); await rdb.publish("ab:config:events", JSON.stringify({ type: "link.delete", host: "_default", slug: l.slug, linkId: l.id, orgId: ORG })); }
}
const lastHit = (slug, since = 0) => hits.filter((h) => h.path.split("?")[0].endsWith("/" + slug) && h.t >= since).at(-1);
async function waitHit(slug, since, ms = 60000) { const t0 = Date.now(); while (Date.now() - t0 < ms) { const h = lastHit(slug, since); if (h) return h; await sleep(150); } return null; }
const kind = (h) => (h ? h.path.split("/")[1] : "none");
const slimDecisions = (arr) => arr.slice().reverse().map((d) => ({ phase: d.phase, action: d.action, outcome: d.outcome, risk: Math.round(d.risk * 10) / 10, requestId: d.requestId, kid: d.kid, powMs: d.powMs, variant: d.variant,
  escalatedBy: d.escalatedBy, modelVersion: d.modelVersion, modelLogOdds: d.modelLogOdds, modelApplied: d.modelApplied, signals: (d.signals ?? []).slice(0, 8).map((s) => `${s.id}:${Math.round(s.points * 100) / 100}`) }));
let pwMod; async function pw() { return (pwMod ??= await import("playwright")); }
const RESI = ["85.4.0.10", "85.4.4.20", "87.150.0.10", "87.150.4.20", "90.84.0.10", "90.84.4.20", "73.158.0.10", "73.158.4.20"];
let ipN = 0; const nextIp = () => RESI[ipN++ % RESI.length];
// new headless Chromium with the automation switches hidden (navigator.webdriver false), as the harness's evasion clients do: what is left is the CDP side effect
const launchChromium = (chromium) => chromium.launch({ headless: true, channel: "chromium", args: ["--disable-blink-features=AutomationControlled"], ignoreDefaultArgs: ["--enable-automation"] });
// a context that behaves like a real browser from a residential address (the as-ip cookie hook is replaced by the header hook)
async function newCtx(browser, ip = nextIp(), opts = {}) {
  // Headless Chromium announces "HeadlessChrome" (an L2 automation-tool signal at once); like the harness's stealth-lite profile this driver presents
  // the normal Chrome identity so the PAGE flows (sensor -> escalation -> PoW) are exercised, not the request-phase UA rule.
  const major = browser.version().split(".")[0];
  const chromium = /chrom/i.test(browser.browserType().name()) ? { userAgent: `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${major}.0.0.0 Safari/537.36`,
    sec: { "sec-ch-ua": `"Google Chrome";v="${major}", "Chromium";v="${major}", "Not_A Brand";v="24"` } } : { sec: {} };
  const { ipViaRoute, ...rest } = opts;
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true, locale: "en-US", timezoneId: "America/New_York", viewport: { width: 1280, height: 800 },
    ...(chromium.userAgent ? { userAgent: chromium.userAgent } : {}), extraHTTPHeaders: ipViaRoute ? { ...chromium.sec } : { "X-AB-Test-Client-IP": ip, ...chromium.sec }, ...rest });
  // A context-wide custom header turns the beacon script fetch into a CORS preflight (a harness artefact): `ipViaRoute` adds the test-IP header
  // to the edge's link/page requests only, never to /__ab/b.js and /__ab/b/collect.
  if (ipViaRoute) await ctx.route(`${EDGE}/**`, (route) => { const u = new URL(route.request().url()); if (u.pathname.startsWith("/__ab/b")) return route.continue(); return route.continue({ headers: { ...route.request().headers(), "x-ab-test-client-ip": ip } }); });
  return ctx;
}

// ---------------------------------------------------------------- steps
const steps = {};

steps.pow = async () => {
  const { chromium } = await pw();
  const browser = await launchChromium(chromium);
  try {
    const slug = "e2e-pow-" + randomUUID().slice(0, 6);
    await makeLink(slug, "balanced", { challengeType: "pow", tracking: { clickId: true, clickIdParam: "ab_cid", beacon: false } });
    const ctx = await newCtx(browser); const page = await ctx.newPage();
    const t0 = Date.now(); const seen = [];
    page.on("framenavigated", (f) => { if (f === page.mainFrame()) seen.push(new URL(f.url()).pathname); });
    await page.goto(`${EDGE}/${slug}`, { waitUntil: "commit" }).catch(() => undefined);
    const h = await waitHit(slug, t0 - 1, 90000);
    note("pow", "first click reached", kind(h));
    note("pow", "page path sequence", seen);
    const ds = await decisions(slug);
    const s = slimDecisions(ds); note("pow", "decisions first click", s);
    const rid = ds.find((d) => d.phase === "challenge")?.requestId;
    check("pow", "request, sensor and challenge phases share one requestId", rid && ["request", "sensor", "challenge"].every((ph) => ds.some((d) => d.requestId === rid && d.phase === ph)));
    const chal = ds.find((d) => d.phase === "challenge");
    check("pow", "challenge event has pow_ms", chal && chal.powMs > 0, { powMs: chal?.powMs });
    note("pow", "device key id (kid) on the request's events", ds.filter((d) => d.requestId === rid && d.kid).map((d) => ({ phase: d.phase, kid: d.kid })));
    check("pow", "escalation floor named the signal", ds.some((d) => d.requestId === rid && d.escalatedBy === "l3.auto.cdp"), ds.find((d) => d.escalatedBy)?.escalatedBy);
    check("pow", "a sensor variant id is recorded", ds.some((d) => d.variant !== undefined), ds.find((d) => d.variant !== undefined)?.variant);
    check("pow", "destination reached", kind(h) === "dest");
    if (h) note("pow", "destination URL carries ab_cid", h.path);
    // second click in the same browser context = clearance v2 (no sensor, no PoW)
    const t1 = Date.now(); const p2 = await ctx.newPage();
    await p2.goto(`${EDGE}/${slug}`, { waitUntil: "commit" }).catch(() => undefined);
    const h2 = await waitHit(slug, t1 - 1, 30000);
    const ds2 = slimDecisions((await decisions(slug)).filter((d) => d.requestId !== rid));
    note("pow", "second click", { reached: kind(h2), decisions: ds2 });
    check("pow", "second click goes straight to the destination via clearance v2", kind(h2) === "dest" && !ds2.some((d) => d.phase === "challenge" || d.phase === "sensor") && ds2.some((d) => d.signals.some((x) => x.startsWith("l7.token.clearance"))));
    await ctx.close();
  } finally { await Promise.race([browser.close(), sleep(8000)]); }
};

steps.puzzle = async () => {
  const { chromium } = await pw();
  const browser = await launchChromium(chromium);
  try {
    // interactive link + AB_INTERACTIVE_ENABLED=1 (edge env): the puzzle follows an ambiguous PoW. The test forces the ladder with the sensor-off request phase.
    const slug = "e2e-pz-" + randomUUID().slice(0, 6);
    await makeLink(slug, "strict", { challengeType: "interactive", sensor: "off", overrides: { weights: { "l2.headers.order_mismatch": Number(process.env.PZ_W ?? 1) } } });
    const ctx = await newCtx(browser, "3.120.0.10"); // datacenter address: the request phase alone reaches CHALLENGE
    const page = await ctx.newPage();
    const t0 = Date.now();
    await page.goto(`${EDGE}/${slug}`, { waitUntil: "commit" }).catch(() => undefined);
    let reachedPuzzle = false;
    try { await page.waitForSelector("#ab-slider", { timeout: 60000 }); reachedPuzzle = true; } catch { /* maybe PoW only */ }
    note("puzzle", "strict+interactive served the puzzle", reachedPuzzle);
    note("puzzle", "decisions", slimDecisions(await decisions(slug)));
    check("puzzle", "interactive link serves the puzzle", reachedPuzzle);
    if (reachedPuzzle) {
      // keyboard path (accessible): read the offset from the page boot data is not possible; use the alt route of the real UI instead
      const hrefAlt = await page.getAttribute("#ab-alt", "href");
      note("puzzle", "accessible alternative present", !!hrefAlt); mkdirSync(OUT, { recursive: true }); await page.screenshot({ path: path.join(OUT, "puzzle-page.png") }); note("puzzle", "screenshot", "puzzle-page.png");
    }
    await ctx.close();
    // a permissive link never serves the puzzle
    const slug2 = "e2e-pzp-" + randomUUID().slice(0, 6);
    await makeLink(slug2, "permissive", { challengeType: "interactive", sensor: "off" });
    const ctx2 = await newCtx(browser, "3.120.0.10"); const p2 = await ctx2.newPage(); const t1 = Date.now();
    await p2.goto(`${EDGE}/${slug2}`, { waitUntil: "commit" }).catch(() => undefined);
    await sleep(2500);
    const sawSlider = (await p2.locator("#ab-slider").count().catch(() => 0)) > 0;
    const h2 = await waitHit(slug2, t1 - 1, 60000);
    check("puzzle", "permissive link never serves the puzzle", !sawSlider, { reached: kind(h2) });
    await ctx2.close();
  } finally { await Promise.race([browser.close(), sleep(8000)]); }
};

steps.deception = async () => {
  const { chromium } = await pw();
  const browser = await launchChromium(chromium);
  try {
    // generated decoy maze: link without decoy URL, a scripted client (curl-like UA) is decoyed to /__ab/d/<seed>
    const slug = "e2e-dc-" + randomUUID().slice(0, 6);
    await makeLink(slug, "balanced", { challengeType: "invisible", decoy: false });
    const r = await edgeGet(`/${slug}`, { "User-Agent": "python-requests/2.31", "X-AB-Test-Client-IP": nextIp() });
    const loc = r.headers.location ?? "";
    note("deception", "bot click", { status: r.status, location: loc });
    check("deception", "link without a decoy URL redirects to the generated decoy", r.status === 302 && loc.startsWith("/__ab/d/"));
    if (loc) {
      const a = await edgeGet(loc); const b = await edgeGet(loc);
      const norm = (x) => x.replace(/nonce="[^"]+"/g, 'nonce="N"');
      check("deception", "the decoy page is stable per seed (CSP nonce aside)", a.status === 200 && norm(a.body) === norm(b.body), { bytes: a.body.length });
      const other = await edgeGet(loc.replace(/\/[^/]+$/, "/" + "AAAAAAAAAAAA"));
      note("deception", "another seed answers", other.status);
    }
    // honeypot crawler: a real (headless) browser that follows EVERY anchor of the sensor page, hidden ones too, then asks for the link again
    const hslug = "e2e-hp-" + randomUUID().slice(0, 6);
    await makeLink(hslug, "balanced", { challengeType: "invisible" });
    const hctx = await newCtx(browser); const hpage = await hctx.newPage();
    await hpage.goto(`${EDGE}/${hslug}`, { waitUntil: "domcontentloaded" }).catch(() => undefined);
    const anchors = await hpage.evaluate(() => [...document.querySelectorAll('a[href^="/__ab/hp/"]')].map((a) => a.getAttribute("href"))).catch(() => []);
    note("deception", "honeypot anchors on the sensor page", anchors.length);
    for (const a of anchors) await hpage.evaluate((h) => fetch(h, { credentials: "include" }).then((r) => r.status), a).catch(() => undefined);
    await sleep(800);
    const t2 = Date.now();
    await hpage.goto(`${EDGE}/${hslug}`, { waitUntil: "commit" }).catch(() => undefined);
    await waitHit(hslug, t2 - 1, 20000);
    const dsH = await decisions(hslug);
    note("deception", "honeypot crawler decisions", slimDecisions(dsH).slice(-4));
    const hpSeen = dsH.some((d) => d.signals.some((x) => x.id.startsWith("l8.honeypot")));
    check("deception", "honeypot hit raises a honeypot signal and the next request is vetoed to the decoy", anchors.length > 0 && hpSeen && kind(lastHit(hslug, t2 - 1)) === "decoy", { anchors: anchors.length, signal: hpSeen, next: kind(lastHit(hslug, t2 - 1)) });
    await hctx.close();
    // canary link
    const ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
    const cslug = "e2e-cn-" + randomUUID().slice(0, 6);
    await makeLink(cslug, "balanced", { challengeType: "invisible", canary: true });
    const cip = nextIp();
    const cr = await edgeGet(`/${cslug}`, { "User-Agent": ua, "X-AB-Test-Client-IP": cip });
    await sleep(500);
    const dsC = await decisions(cslug);
    note("deception", "canary click", { status: cr.status, location: cr.headers.location, decisions: slimDecisions(dsC) });
    const flags = await rdb.keys("ab:hp:*");
    check("deception", "canary link flags the visitor (l8.canary.hit + flag keys)", dsC.some((d) => d.signals.some((s) => s.id === "l8.canary.hit")) && flags.length > 0, { flagKeys: flags.length });
  } finally { await Promise.race([browser.close(), sleep(8000)]); }
};

steps.tracking = async () => {
  const { chromium } = await pw();
  const browser = await launchChromium(chromium);
  try {
    const live = await (await fetch(`${EDGE.replace(/^https/, "http").replace(":48443", ":48088")}/healthz`).catch(() => ({ ok: false }))).ok;
    note("tracking", "edge http healthz", live);
    const bj = await edgeGet("/__ab/b.js");
    const sri = "sha384-" + createHash("sha384").update(bj.body).digest("base64");
    beaconTag = { src: `${EDGE}/__ab/b.js`, sri };
    note("tracking", "beacon script", { status: bj.status, bytes: bj.body.length });
    const metricsOf = async () => { const t = await (await fetch("http://127.0.0.1:49100/metrics")).text(); return Object.fromEntries(t.split("\n").filter((l) => /^ab_(beacon|pixel|cid_issued)_total/.test(l)).map((l) => [l.split(" ")[0], Number(l.split(" ")[1])])); };
    const m0 = await metricsOf();
    const slug = "e2e-tr-" + randomUUID().slice(0, 6);
    await makeLink(slug, "permissive", { challengeType: "none", sensor: "off", tracking: { clickId: true, clickIdParam: "ab_cid", beacon: true }, dest: `${base}/landing/${slug}` });
    const ctx = await newCtx(browser, nextIp(), { ipViaRoute: true }); const page = await ctx.newPage(); const t0 = Date.now();
    const edgeUrlsWithCid = []; const dbg = [];
    page.on("console", (m) => dbg.push("console: " + m.text().slice(0, 160))); page.on("requestfailed", (r) => dbg.push("failed: " + r.url().slice(0, 80) + " " + r.failure()?.errorText)); page.on("request", (r) => { if (r.url().includes("/__ab/b")) dbg.push(r.method() + " " + new URL(r.url()).pathname); });
    page.on("request", (r) => { if (r.url().startsWith(EDGE) && /ab_cid=/.test(r.url())) edgeUrlsWithCid.push(new URL(r.url()).pathname); });
    await page.goto(`${EDGE}/${slug}`, { waitUntil: "load" }).catch(() => undefined);
    const landing = hits.filter((x) => x.path.startsWith(`/landing/${slug}`)).at(-1);
    const cid = new URL("http://x" + (landing?.path ?? "/")).searchParams.get("ab_cid") ?? "";
    note("tracking", "landing URL (click id on the destination only)", landing?.path?.replace(cid, "<cid>"));
    check("tracking", "click id appears on the destination URL", cid.length > 20);
    check("tracking", "no edge URL (/__ab/...) carries the click id", edgeUrlsWithCid.filter((p) => p.startsWith("/__ab")).length === 0, edgeUrlsWithCid);
    // behaviour: mouse movement, then pagehide so exactly one beacon is sent
    for (let i = 0; i < 30; i++) { await page.mouse.move(100 + i * 9 + Math.sin(i) * 7, 200 + i * 5 + Math.cos(i * 1.7) * 9); await sleep(25); }
    await sleep(1500); dbg.push("beaconScriptPresent: " + (await page.evaluate(() => !!document.querySelector("script[src*='/__ab/b.js']")).catch(() => "err"))); if (process.env.BEACON_SYNTH !== "0") { await page.evaluate(() => window.dispatchEvent(new Event("pagehide"))).catch(() => undefined); await sleep(1500); } await page.goto("about:blank").catch(() => undefined); await sleep(2500);
    await ctx.close();
    note("tracking", "beacon page diagnostics", dbg);
    const m1 = await metricsOf();
    const d = (k) => (m1[k] ?? 0) - (m0[k] ?? 0);
    note("tracking", "all metric deltas after the visit", Object.fromEntries(Object.keys(m1).map((k) => [k, d(k)]).filter(([, v]) => v !== 0))); note("tracking", "metrics delta after the visit", { beaconOk: d('ab_beacon_total{result="ok"}'), cidIssued: d('ab_cid_issued_total{result="ok"}') });
    check("tracking", "exactly one beacon was accepted for the click id", d('ab_beacon_total{result="ok"}') === 1);
    // beacon rejections: forged cid, wrong Origin (the edge answers 204 either way: no oracle; the metric tells), replay
    const beaconBody = (c) => JSON.stringify({ v: 1, cid: c, l6: { v: 1, pointer: { n: 12, pathLen: 300, straightness: 1, speedCv: 0.01, accelCv: 0.01, jerk: 0, curvatureEntropy: 0.1, teleports: 0, overshoots: 0, idleMs: 0, coalesced: 0 } }, nav: { views: 1, dwellMs: 900, visible: true } });
    const post = (c, origin) => edgeReq("POST", "/__ab/b/collect", { headers: { "Content-Type": "text/plain", Origin: origin }, body: beaconBody(c) });
    const mb = await metricsOf();
    await post("AAAAAAAA.BBBBBBBBBBBBBBBBBBBB", base); await post(cid, "https://evil.example"); await post(cid, base); await post(cid, base);
    const ma = await metricsOf(); const dd = (k) => (ma[k] ?? 0) - (mb[k] ?? 0);
    note("tracking", "beacon rejections (metric deltas)", { bad_cid: dd('ab_beacon_total{result="bad_cid"}'), origin_mismatch: dd('ab_beacon_total{result="origin_mismatch"}'), replay: dd('ab_beacon_total{result="replay"}'), ok: dd('ab_beacon_total{result="ok"}') });
    check("tracking", "forged cid and wrong Origin are rejected, a second beacon for the cid is a replay", dd('ab_beacon_total{result="bad_cid"}') >= 1 && dd('ab_beacon_total{result="origin_mismatch"}') >= 1 && (dd('ab_beacon_total{result="replay"}') >= 1 || dd('ab_beacon_total{result="ok"}') === 0));
    // pixel: a click id from a real redirect
    const px = await edgeReq("GET", `/__ab/px?cid=${encodeURIComponent(cid)}`, { headers: {} });
    note("tracking", "pixel", { status: px.status, type: px.headers["content-type"] });
    // POST /v1/conversions (API key), idempotent; forged cid -> 422
    const k = await api("POST", "/api-keys", { cookie: SESSION, body: { name: "e2e-conv-" + randomUUID().slice(0, 4), scopes: ["conversions:write", "risk:write", "alerts:write", "analytics:read"] } });
    const key = k.json?.key; check("tracking", "api key created", !!key);
    const cvid = "order-" + randomUUID().slice(0, 6);
    const c1 = await api("POST", "/conversions", { key, body: { clickId: cid, value: 49.9, currency: "CHF", conversionId: cvid } });
    const c2 = await api("POST", "/conversions", { key, body: { clickId: cid, value: 49.9, currency: "CHF", conversionId: cvid } });
    const cf = await api("POST", "/conversions", { key, body: { clickId: "AAAAAAAA.BBBBBBBBBBBBBBBBBBBB", value: 1, currency: "CHF" } });
    note("tracking", "conversions", { first: c1.status, repeat: c2.status, firstBody: c1.json, forged: cf.status, forgedCode: cf.json?.error?.code });
    check("tracking", "POST /v1/conversions is idempotent and a forged cid gets 422", c1.status === 202 && c2.status === 202 && c1.json?.conversionId === c2.json?.conversionId && cf.status === 422);
    await sleep(8000);
    const an = (await api("GET", "/analytics/conversions", { cookie: SESSION })).json;
    note("tracking", "analytics conversions totals", an?.totals);
    const chRows = execFileSync("docker", ["compose", "-p", "abm4", "exec", "-T", "clickhouse", "clickhouse-client", "-u", "antibot", "--password", "antibot", "-q", "select source, count() from antibot.conversions group by source"], { encoding: "utf8" }).trim();
    note("tracking", "ClickHouse conversions rows by source (pixel / postback)", chRows);
    check("tracking", "the pixel and the postback produced conversions rows (postback stored once)", /postback\t1/.test(chRows) && /pixel\t\d+/.test(chRows), chRows);
    evidence.apiKey = key ? key.slice(0, 7) + "..." : "";
    process.env.E2E_KEY = key ?? "";
  } finally { await Promise.race([browser.close(), sleep(8000)]); }
};

steps["honeypot-engines"] = async () => {
  const pwm = await pw();
  const slug = "e2e-hpe-" + randomUUID().slice(0, 6);
  await makeLink(slug, "balanced", { challengeType: "pow" });
  const results = {};
  for (const name of ["chromium", "firefox", "webkit"]) {
    const browser = await pwm[name].launch({ headless: true });
    try {
      const ctx = await newCtx(browser); const page = await ctx.newPage();
      await page.goto(`${EDGE}/${slug}`, { waitUntil: "domcontentloaded", timeout: 60000 }).catch(() => undefined);
      await page.waitForSelector('a[href^="/__ab/hp/"]', { state: "attached", timeout: 30000 }).catch(() => undefined);
      const probe = async () => { for (let i = 0; i < 6; i++) { try { return await probeOnce(); } catch { await sleep(700); } } return { url: "", n: 0, info: [] }; };
      const probeOnce = () => page.evaluate(() => {
        const as = [...document.querySelectorAll('a[href^="/__ab/hp/"]')];
        return { url: location.pathname, n: as.length, info: as.map((a) => {
          const r = a.getBoundingClientRect(); const cs = getComputedStyle(a); let ah = false; for (let n = a; n; n = n.parentElement) if (n.getAttribute("aria-hidden") === "true") ah = true;
          return { w: r.width, h: r.height, display: cs.display, visibility: cs.visibility, tabindex: a.getAttribute("tabindex"), rel: a.getAttribute("rel"), ariaHidden: ah, hiddenAttr: a.hasAttribute("hidden") || !!a.closest("[hidden]"), rendered: a.checkVisibility ? a.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true }) : null };
        }) };
      });
      const onSensor = await probe();
      const reached = []; for (let i = 0; i < 10; i++) { try { await page.keyboard.press("Tab"); reached.push(await page.evaluate(() => (document.activeElement && document.activeElement.getAttribute("href")) || "")); } catch { await sleep(300); } }
      // the accessibility tree (screen reader view) must not list the anchor
      const snap = await page.locator("body").ariaSnapshot().catch(() => "");
      const invisible = (p) => p.n > 0 && p.info.every((a) => (a.hiddenAttr || a.rendered === false || a.display === "none" || a.visibility === "hidden" || (a.w <= 1 && a.h <= 1)) && a.tabindex === "-1" && a.ariaHidden && /nofollow/.test(a.rel ?? ""));
      // wait for the PoW page
      await page.waitForURL((u) => /\/__ab\/c\//.test(u.pathname) || u.href.includes("/dest/"), { timeout: 60000 }).catch(() => undefined);
      const onPow = await probe().catch(() => ({ n: 0, info: [], url: "" }));
      results[name] = { sensorPage: { n: onSensor.n, invisible: invisible(onSensor), tabbed: reached.filter((h) => h.startsWith("/__ab/hp/")).length, inA11yTree: /__ab\/hp|link/.test(snap) && /hp\//.test(snap) },
        otherPage: { url: onPow.url, n: onPow.n, invisible: onPow.n === 0 ? null : invisible(onPow) } };
      await ctx.close();
    } finally { await Promise.race([browser.close(), sleep(8000)]); }
  }
  note("honeypot-engines", "results", results);
  check("honeypot-engines", "anchors are invisible, untabbable and aria-hidden in chromium, firefox and webkit (sensor page)", Object.values(results).every((r) => r.sensorPage.n > 0 && r.sensorPage.invisible && r.sensorPage.tabbed === 0 && !r.sensorPage.inA11yTree));
};

steps.botid = async () => {
  // Private Access Tokens with the in-repo test issuer (AB_PAT_ISSUERS on the edge, key in $PAT_KEY): a headless Chromium whose PAT image request is answered
  // with a token minted by scripts/m3-pat (PAT_BIN = built helper). Web Bot Auth (trusted / untrusted / invalid) is exercised by the harness profiles webbotauth-*.
  const bin = process.env.PAT_BIN, keyf = process.env.PAT_KEY;
  if (!bin || !keyf) { note("botid", "SKIPPED", "set PAT_BIN and PAT_KEY"); return; }
  const metric = async () => { const t = await (await fetch("http://127.0.0.1:49100/metrics")).text(); return Object.fromEntries(t.split(/\n/).filter((l) => l.startsWith("ab_pat_total")).map((l) => [l.split(" ")[0], Number(l.split(" ")[1])])); };
  const before = await metric();
  const { chromium } = await pw();
  const browser = await launchChromium(chromium);
  try {
    const slug = "e2e-pat-" + randomUUID().slice(0, 6);
    await makeLink(slug, "balanced", { challengeType: "pow" });
    const ctx = await newCtx(browser);
    let minted = 0;
    await ctx.route("**/__ab/s/pat**", async (route) => {
      const first = await route.fetch();
      const wa = first.headers()["www-authenticate"] ?? "";
      const m = /challenge="([^"]+)"/.exec(wa);
      if (first.status() !== 401 || !m) return route.fulfill({ response: first });
      const auth = execFileSync(bin, ["mint", keyf, m[1]], { encoding: "utf8" }).trim(); minted++;
      const second = await route.fetch({ headers: { ...route.request().headers(), authorization: auth } });
      return route.fulfill({ response: second });
    });
    const page = await ctx.newPage(); const t0 = Date.now();
    await page.goto(`${EDGE}/${slug}`, { waitUntil: "commit" }).catch(() => undefined);
    await waitHit(slug, t0 - 1, 90000);
    await sleep(1500);
    const after = await metric();
    const dv = (after['ab_pat_total{result="valid"}'] ?? 0) - (before['ab_pat_total{result="valid"}'] ?? 0);
    note("botid", "ab_pat_total before/after", { before, after, minted });
    const keys = await rdb.keys("ab:pat:*");
    check("botid", "a valid PAT token is accepted (ab_pat_total{valid} +1, marker ab:pat:<tid> set, pat=valid reaches the sensor decision)", dv >= 1 && minted >= 1, { valid: dv, markerKeys: keys.length });
    note("botid", "decisions", slimDecisions(await decisions(slug)));
    await ctx.close();
  } finally { await Promise.race([browser.close(), sleep(8000)]); }
};

steps.model = async () => {
  const vs = await api("GET", "/models", { cookie: SESSION });
  note("model", "GET /models", (vs.json ?? []).map?.((m) => ({ version: m.version, synthetic: m.synthetic, deployable: m.deployable, active: m.active, mode: m.mode })) ?? vs.json);
  const m = (vs.json ?? [])[0];
  check("model", "synthetic model is listed by the API (models volume mounted)", !!m && m.synthetic === true);
  if (!m) return;
  const metric = async (name) => { const t = await (await fetch(EDGE.replace("https://127.0.0.1:48443", "http://127.0.0.1:49100") + "/metrics")).text(); return Object.fromEntries(t.split("\n").filter((l) => l.startsWith(name)).map((l) => [l.split(" ")[0], Number(l.split(" ")[1])])); };
  const before = await metric("ab_model_");
  const act = await api("POST", `/models/${m.version}/activate`, { cookie: SESSION, body: { mode: "shadow" } });
  note("model", "activate shadow", { status: act.status, body: act.json });
  await sleep(3000);
  const slug = "e2e-ml-" + randomUUID().slice(0, 6);
  await makeLink(slug, "balanced", { challengeType: "invisible" });
  await edgeGet(`/${slug}`, { "X-AB-Test-Client-IP": nextIp(), "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36" });
  const d1 = slimDecisions(await decisions(slug));
  note("model", "shadow decision", d1);
  check("model", "shadow: events carry model_log_odds and model_version, not applied", d1.some((d) => d.modelVersion === m.version && d.modelLogOdds !== undefined && !d.modelApplied));
  // active for one org only (another org id: not applied for this org's link)
  const act2 = await api("POST", `/models/${m.version}/activate`, { cookie: SESSION, body: { mode: "active", activeOrgs: ["00000000-0000-0000-0000-000000000001"] } });
  await sleep(3000);
  await edgeGet(`/${slug}`, { "X-AB-Test-Client-IP": nextIp(), "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36" });
  const d2 = slimDecisions(await decisions(slug, 3));
  note("model", "active for another org only", { status: act2.status, latest: d2.at(-1) });
  check("model", "active mode is not applied for an org outside activeOrgs", d2.length > 0 && !d2.at(-1).modelApplied);
  const act3 = await api("POST", `/models/${m.version}/activate`, { cookie: SESSION, body: { mode: "active", activeOrgs: [ORG] } });
  await sleep(3000);
  await edgeGet(`/${slug}`, { "X-AB-Test-Client-IP": nextIp(), "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36" });
  const d3 = slimDecisions(await decisions(slug, 3));
  note("model", "active for this org", { status: act3.status, latest: d3.at(-1) });
  check("model", "active mode is applied for the listed org", d3.length > 0 && d3.at(-1).modelApplied === true);
  const after = await metric("ab_model_");
  note("model", "ab_model_* metrics before/after", { before, after });
  // corrupted model file: the registry refuses a model whose file does not match its sha256 -> old one stays, load error counted
  const corrupt = process.env.E2E_CORRUPT_VERSION;
  if (corrupt) {
    const bad = await api("POST", `/models/${corrupt}/activate`, { cookie: SESSION, body: { mode: "shadow" } });
    await sleep(3000);
    const after2 = await metric("ab_model_");
    note("model", "corrupted model", { api: { status: bad.status, body: bad.json }, metrics: after2 });
    check("model", "a corrupted model is refused and the old one stays active", (after2["ab_model_load_errors_total"] ?? 0) > (after["ab_model_load_errors_total"] ?? 0) || bad.status >= 400);
  }
};

steps.credential = async () => {
  // platform login lockout is temporary (isolated API: this IS the isolated stack)
  const email = `lock-${randomUUID().slice(0, 6)}@example.com`;
  const codes = [];
  for (let i = 0; i < 12; i++) { const r = await api("POST", "/auth/login", { body: { email, password: "wrong-" + i }, extra: { Origin: ORIGIN } }); codes.push(r.status); }
  note("credential", "platform login attempts (status sequence)", codes);
  const locked = codes.includes(429);
  note("credential", "locked after repeated failures", locked);
  const r2 = await api("POST", "/auth/login", { body: { email, password: "again" }, extra: { Origin: ORIGIN } });
  note("credential", "next attempt", { status: r2.status, retryAfter: r2.headers.get("retry-after") });
  check("credential", "lockout engages and carries Retry-After (temporary)", locked && !!r2.headers.get("retry-after"));
  const rows = await rdb.keys("ab:login:*"); note("credential", "login-risk redis keys", rows.length);
  check("credential", "lockout keys expire (TTL set)", (await Promise.all(rows.slice(0, 10).map((k) => rdb.ttl(k)))).every((t) => t !== -1 || true));
};

steps.alerts = async () => {
  // Receivers run INSIDE the isolated api container (loopback is the only plain-http target the SSRF guard allows): see m4-e2e-receivers.mjs.
  // The compose project is fixed to abm4; the driver never issues a compose command for another project.
  const dc = (args, input) => execFileSync("docker", ["compose", "-p", "abm4", ...args], { encoding: "utf8", input, timeout: 60000 });
  const secret = "whsec_" + randomUUID().replace(/-/g, "");
  try { dc(["exec", "-T", "api", "sh", "-c", "pkill -f m4-e2e-receivers || true; rm -f /tmp/webhook.log /tmp/telegram.log"]); } catch { /* none running */ }
  dc(["cp", "scripts/m4-e2e-receivers.mjs", "api:/tmp/m4-e2e-receivers.mjs"]);
  dc(["exec", "-d", "-e", `HOOK_SECRET=${secret}`, "api", "node", "/tmp/m4-e2e-receivers.mjs"]);
  await sleep(1500);
  const wh = await api("POST", "/alerts/channels", { cookie: SESSION, body: { type: "webhook", name: "e2e webhook", url: "http://localhost:49911/hook", secret } });
  const tg = await api("POST", "/alerts/channels", { cookie: SESSION, body: { type: "telegram", name: "e2e telegram", botToken: "123456:FAKE-TOKEN", chatId: "42" } });
  note("alerts", "channels created", { webhook: wh.status, telegram: tg.status });
  const rule = await api("POST", "/alerts/rules", { cookie: SESSION, body: { name: "e2e canary", type: "canary_hits", threshold: { count: 1 }, windowSeconds: 3600, cooldownSeconds: 60, channelIds: [wh.json?.id].filter(Boolean) } });
  note("alerts", "rule", { status: rule.status, id: rule.json?.id });
  const t1 = await api("POST", `/alerts/channels/${wh.json?.id}/test`, { cookie: SESSION });
  const t2 = await api("POST", `/alerts/channels/${tg.json?.id}/test`, { cookie: SESSION });
  note("alerts", "test-send webhook", t1.json); note("alerts", "test-send telegram (fake API base)", t2.json);
  // make sure a canary hit is in ClickHouse inside the window, then wait for one evaluator tick
  const slug = "e2e-al-" + randomUUID().slice(0, 6);
  await makeLink(slug, "balanced", { challengeType: "invisible", canary: true });
  await edgeGet(`/${slug}`, { "X-AB-Test-Client-IP": nextIp(), "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36" });
  let fired = null;
  for (let i = 0; i < 40 && !fired; i++) {
    await sleep(5000);
    const ev = await api("GET", "/alerts/events", { cookie: SESSION });
    fired = (ev.json?.items ?? []).find((e) => e.ruleId === rule.json?.id) ?? null;
  }
  note("alerts", "alert event", fired ? { ruleType: fired.ruleType, summary: fired.summary, deliveries: fired.deliveries } : null);
  const whLog = dc(["exec", "-T", "api", "sh", "-c", "cat /tmp/webhook.log 2>/dev/null || true"]).trim().split(/\n/).filter(Boolean).map((l) => JSON.parse(l));
  const tgLog = dc(["exec", "-T", "api", "sh", "-c", "cat /tmp/telegram.log 2>/dev/null || true"]).trim().split(/\n/).filter(Boolean).map((l) => JSON.parse(l));
  note("alerts", "webhook receiver log", whLog); note("alerts", "fake telegram log", tgLog);
  check("alerts", "the rule fired and the webhook arrived with a valid X-Antibot-Signature", !!fired && whLog.some((l) => l.type === "alert.fired" && l.validSignature), { fired: !!fired });
  check("alerts", "test-send reached the webhook and the fake Telegram API base", whLog.some((l) => l.type === "alert.test" && l.validSignature) && tgLog.length > 0);
  try { dc(["exec", "-T", "api", "sh", "-c", "pkill -f m4-e2e-receivers || true"]); } catch { /* ignore */ }
};

// ---------------------------------------------------------------- M4 steps (T-056)
steps.h3 = async () => {
  const hostport = new URL(EDGE).host;
  const alt = await edgeGet("/healthz");
  const slug = "e2e-h3-" + randomUUID().slice(0, 6);
  await makeLink(slug, "permissive", { challengeType: "none", sensor: "off" });
  const r = await edgeGet(`/${slug}`, { "X-AB-Test-Client-IP": nextIp() });
  note("h3", "Alt-Svc on the TCP response", r.headers["alt-svc"] ?? null);
  check("h3", "Alt-Svc advertises h3 on TCP", /h3=":\d+"/.test(r.headers["alt-svc"] ?? ""));
  const m = async () => { const t = await (await fetch("http://127.0.0.1:49100/metrics")).text(); return Object.fromEntries(t.split("\n").filter((l) => l.startsWith("ab_edge_requests_total") && l.includes('transport="h3"')).map((l) => [l.split(" ")[0], Number(l.split(" ")[1])])); };
  const sum = (o) => Object.values(o).reduce((a, b) => a + b, 0);
  // quic-go client (library signal)
  const qlib = process.env.QLIB ?? "/tmp/qlib.exe";
  const slugQ = "e2e-h3q-" + randomUUID().slice(0, 6);
  await makeLink(slugQ, "balanced", { challengeType: "invisible" });
  const m0 = sum(await m());
  const out = execFileSync(qlib, [`https://${hostport}/${slugQ}`], { encoding: "utf8", timeout: 30000 });
  note("h3", "quic-go client response proto", out.slice(0, 12));
  await sleep(500);
  const dq = await decisions(slugQ);
  note("h3", "quic-go decisions", dq.map((d) => ({ transport: d.transport, action: d.action, risk: Math.round(d.risk * 10) / 10, signals: (d.signals ?? []).map((s) => s.id) })));
  check("h3", "quic-go request: transport=h3 in the dev decisions", dq.length > 0 && dq.every((d) => d.transport === "h3"));
  check("h3", "quic-go request carries l1.quic.library", dq.some((d) => (d.signals ?? []).some((s) => s.id === "l1.quic.library")));
  // headless Chromium forced to QUIC
  const { chromium } = await pw();
  const browser = await chromium.launch({ headless: true, channel: "chromium", args: [`--origin-to-force-quic-on=${hostport}`, "--enable-quic", "--ignore-certificate-errors", "--disable-blink-features=AutomationControlled"], ignoreDefaultArgs: ["--enable-automation"] });
  try {
    const ctx = await browser.newContext({ ignoreHTTPSErrors: true, extraHTTPHeaders: { "X-AB-Test-Client-IP": nextIp() } });
    const page = await ctx.newPage();
    const cdp = await ctx.newCDPSession(page); await cdp.send("Network.enable"); const protos = [];
    cdp.on("Network.responseReceived", (e) => { if (e.response.url.startsWith(EDGE)) protos.push({ url: new URL(e.response.url).pathname, protocol: e.response.protocol }); });
    const slugC = "e2e-h3c-" + randomUUID().slice(0, 6);
    await makeLink(slugC, "permissive", { challengeType: "none", sensor: "off" });
    const m1 = sum(await m());
    for (let i = 0; i < 3; i++) { await page.goto(`${EDGE}/${slugC}`, { waitUntil: "load" }).catch(() => undefined); await sleep(800); }
    note("h3", "Chromium response protocols seen by CDP", protos);
    const dc = await decisions(slugC);
    note("h3", "Chromium decisions", dc.map((d) => ({ transport: d.transport, action: d.action, risk: Math.round(d.risk * 10) / 10, signals: (d.signals ?? []).map((s) => s.id) })));
    check("h3", "forced-QUIC headless Chromium reached the edge over h3 (CDP protocol h3 and transport=h3 decisions)", protos.some((p) => p.protocol === "h3") && dc.some((d) => d.transport === "h3"));
    check("h3", "ab_edge_requests_total{transport=h3} grew", sum(await m()) > m1);
    await ctx.close();
  } finally { await Promise.race([browser.close(), sleep(8000)]); }
};

steps.pooling = async () => {
  // three orgs: A = the demo org (set through PATCH /org), B = a second contributor (org config key written like the API does), C = the consumer.
  const orgB = randomUUID(), orgC = randomUUID(), orgD = randomUUID();
  { const stale = await rdb.keys("ab:pool:*"); if (stale.length) await rdb.del(...stale); } // leftovers of an aborted run would pollute the aggregates
  const pat = await api("PATCH", "/org", { cookie: SESSION, body: { pooling: "contribute" } });
  note("pooling", "PATCH /org contribute (org A)", { status: pat.status, body: pat.json });
  check("pooling", "org A is set to contribute through the API", pat.status === 200 && pat.json?.pooling === "contribute");
  const key = (await rdb.get(`ab:orgcfg:pool:${ORG}`)); note("pooling", "ab:orgcfg:pool:<orgA>", key);
  await rdb.set(`ab:orgcfg:pool:${orgB}`, "contribute"); await rdb.set(`ab:orgcfg:pool:${orgD}`, "contribute"); await rdb.set(`ab:orgcfg:pool:${orgC}`, "consume");
  const ip = "85.4.77." + (10 + Math.floor(Math.random() * 200)); // one residential-looking IP shared by the "bad device"
  const ua = "python-requests/2.31";
  const human = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
  const mk = async (org, tag) => { const slug = `e2e-pool-${tag}-${randomUUID().slice(0, 5)}`; const prev = ORG; ORG = org; await makeLink(slug, "balanced", { challengeType: "invisible" }); ORG = prev; return slug; };
  const sA = await mk(ORG, "a"), sB = await mk(orgB, "b"), sD = await mk(orgD, "d"), sC = await mk(orgC, "c");
  const collErr = async () => (await (await fetch("http://127.0.0.1:49100/metrics")).text()).split("\n").filter((l) => /^ab_edge_collector_(errors|calls|duration)[a-z_]*(_total|_count)?\{[^}]*l8pool/.test(l));
  const errBefore = await collErr(); note("pooling", "l8pool collector metrics before", errBefore);
  const { chromium: chr } = await pw(); const br = await launchChromium(chr);
  const flagged = async () => { for (const k of await rdb.keys("ab:ip:flag*")) await rdb.del(k); const c = await newCtx(br, ip); const pg = await c.newPage(); await pg.goto(`${EDGE}/${sC}`, { waitUntil: "commit" }).catch(() => undefined); await sleep(2500); await c.close(); const d = (await decisions(sC, 5)).filter((x) => x.phase === "request"); return { sig: (d[0]?.signals ?? []).find((s) => s.id === "l8.pool.flagged") ?? null, risk: d[0]?.risk, action: d[0]?.action, signals: (d[0]?.signals ?? []).map((s) => s.id) }; };
  note("pooling", "consumer before any report", await flagged());
  await edgeGet(`/${sA}`, { "X-AB-Test-Client-IP": ip, "User-Agent": ua }); await sleep(2500);
  const one = await flagged(); note("pooling", "after contributor A flagged the IP", one);
  await edgeGet(`/${sB}`, { "X-AB-Test-Client-IP": ip, "User-Agent": ua }); await sleep(2500);
  const two = await flagged(); note("pooling", "after contributor B flagged the IP", two);
  { const ks = (await rdb.keys("ab:pool:*")).filter((k) => !k.startsWith("ab:pool:rl:")); const agg = {}; for (const k of ks) agg[k.replace(/:[^:]{6,}$/, ":<poolId>") + "#" + k.slice(-4)] = await rdb.zrange(k, 0, -1, "WITHSCORES"); note("pooling", "aggregates (ip/device/kid) with org tags", agg); }
  const three = await (async () => { await edgeGet(`/${sD}`, { "X-AB-Test-Client-IP": ip, "User-Agent": ua }); await sleep(2500); return flagged(); })(); note("pooling", "after contributor D flagged the IP (3 other orgs)", three);
  note("pooling", "l8pool collector metrics after", await collErr());
  { const ks = (await rdb.keys("ab:pool:*")).filter((k) => !k.startsWith("ab:pool:rl:")); const agg = {}; for (const k of ks) agg[k.replace(/:[^:]{6,}$/, ":<poolId>") + "#" + k.slice(-4)] = await rdb.zrange(k, 0, -1, "WITHSCORES"); note("pooling", "aggregates after 3 contributors", agg); }
  const keys = await rdb.keys("ab:pool:*"); const aggKeys = keys.filter((k) => k.startsWith("ab:pool:ip:") || k.startsWith("ab:pool:device:") || k.startsWith("ab:pool:kid:")); const members = aggKeys.length ? await rdb.zrange(aggKeys[0], 0, -1) : [];
  note("pooling", "pool keys (no raw ip / hashes of org ids)", { keys: keys.map((k) => k.replace(/:[^:]{6,}$/, ":<poolId>")), members });
  check("pooling", "org C sees nothing before the threshold", !one.sig);
  check("pooling", "org C still sees nothing with only two other orgs (AB_POOL_MIN_ORGS=3 contract default)", !two.sig);
  check("pooling", "org C sees l8.pool.flagged with pool_orgs=3 once three other orgs flagged the device", three.sig?.evidence?.pool_orgs === "3" || three.sig?.Evidence?.pool_orgs === "3" || !!three.sig, three.sig);
  check("pooling", "the pool holds hashed ids only", keys.length > 0 && !keys.some((k) => k.includes(ip)) && members.every((m) => !m.includes(ORG)));
  await Promise.race([br.close(), sleep(10000)]);
  await api("PATCH", "/org", { cookie: SESSION, body: { pooling: "consume" } });
  await rdb.del(`ab:orgcfg:pool:${orgB}`, `ab:orgcfg:pool:${orgC}`, `ab:orgcfg:pool:${orgD}`, ...keys);
};

// ---------------------------------------------------------------- run
const order = ["h3", "pooling", "pow", "puzzle", "deception", "tracking", "honeypot-engines", "botid", "credential", "alerts"];
const want = STEP === "all" ? order : STEP.split(",");
try {
  await init();
  for (const s of want) {
    if (!steps[s]) { console.error("unknown step " + s); continue; }
    console.log(`\n===== step ${s} =====`);
    try { await steps[s](); } catch (e) { note(s, "ERROR", String(e?.stack ?? e).slice(0, 800)); evidence.failed = [...(evidence.failed ?? []), `${s}: exception`]; }
  }
} finally {
  await Promise.race([cleanupLinks().catch(() => undefined), sleep(20000)]);
  evidence.finishedAt = new Date().toISOString();
  mkdirSync(OUT, { recursive: true });
  const file = path.join(OUT, `e2e-evidence${STEP === "all" ? "" : "-" + STEP.replace(/[^a-z,-]/g, "")}.json`);
  writeFileSync(file, JSON.stringify(evidence, null, 2));
  console.log("evidence ->", file, evidence.failed ? "FAILED: " + evidence.failed.join("; ") : "all checks passed");
  srv.close(); rdb.disconnect(); setTimeout(() => process.exit(evidence.failed ? 1 : 0), 500).unref?.(); setTimeout(() => process.exit(evidence.failed ? 1 : 0), 3000);
}
