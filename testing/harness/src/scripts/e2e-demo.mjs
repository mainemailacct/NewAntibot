// M1 end-to-end demo against the RUNNING compose stack (edge 8443, api 4000, dashboard 3000, ClickHouse 8123).
//   AB_SEED_PASSWORD=... node testing/harness/src/scripts/e2e-demo.mjs [outDir]
// Creates a protected link as the demo user, opens it in the host Microsoft Edge (normal launch, temp profile),
// curl, Playwright headless; checks ClickHouse, dashboard counts, SSE live feed through the dashboard proxy and the
// "Why?" view; writes screenshots + e2e-result.json into outDir (default docs/reports/m1).
import { spawn, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import { chromium } from "playwright";

const API = "http://localhost:4000/v1";
const DASH = "http://localhost:3000";
const EDGE = "https://localhost:8443";
const PW = process.env.AB_SEED_PASSWORD;
if (!PW) throw new Error("AB_SEED_PASSWORD required");
const out = path.resolve(process.argv[2] ?? "docs/reports/m1");
mkdirSync(out, { recursive: true });
const slug = `e2e-${Date.now().toString(36)}`;
const result = { slug, steps: {} };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// local destination server: proves who really got redirected to the destination
const hits = [];
const dest = http.createServer((req, res) => {
  hits.push({ path: req.url, ua: (req.headers["user-agent"] ?? "").slice(0, 40), t: Date.now() });
  res.setHeader("content-type", "text/html");
  res.end("<h1 style='font-family:sans-serif'>Real destination reached</h1>");
});
await new Promise((r) => dest.listen(7071, r));

// API session
const login = await fetch(`${API}/auth/login`, {
  method: "POST",
  headers: { "content-type": "application/json", origin: DASH },
  body: JSON.stringify({ email: "demo@antibot.local", password: PW }),
});
if (!login.ok) throw new Error(`login ${login.status}`);
const cookie = login.headers.getSetCookie().map((c) => c.split(";")[0]).join("; ");
const api = (p, init = {}) =>
  fetch(`${API}${p}`, { ...init, headers: { "content-type": "application/json", origin: DASH, cookie, ...(init.headers ?? {}) } });
const link = await (
  await api("/links", {
    method: "POST",
    body: JSON.stringify({
      destinationUrl: `http://localhost:7071/${slug}`,
      slug,
      title: "M1 E2E demo",
      protection: { mode: "balanced", challengeType: "invisible", botAction: "decoy" },
    }),
  })
).json();
if (!link.id) throw new Error(`create link: ${JSON.stringify(link)}`);
result.link = { id: link.id, shortUrl: link.shortUrl, destinationUrl: link.destinationUrl };
await sleep(1500);

const ch = async (sql) => {
  const r = await fetch("http://localhost:8123/?user=antibot&password=antibot&default_format=JSONEachRow", { method: "POST", body: sql });
  return (await r.text()).trim().split("\n").filter(Boolean).map((l) => JSON.parse(l));
};

// dashboard: login, open overview + live feed, capture "before"
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1360, height: 900 } });
await page.goto(`${DASH}/login`);
await page.getByLabel("Email").fill("demo@antibot.local");
await page.getByLabel("Password").fill(PW);
await page.getByRole("button", { name: "Sign in" }).click();
await page.getByRole("heading", { name: "Overview" }).waitFor();
await sleep(3000);
const kpi = async () => (await page.locator("main").innerText()).slice(0, 400).replace(/\n+/g, " | ");
result.steps.dashboardBefore = await kpi();
await page.screenshot({ path: path.join(out, "01-overview-before.png"), fullPage: true });
const feedBefore = await page.getByTestId("feed-item").count();

// 1. host Microsoft Edge, normal launch
const edgeExe = "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe";
const prof = mkdtempSync(path.join(tmpdir(), "ab-e2e-edge-"));
const edge = spawn(
  edgeExe,
  [`--user-data-dir=${prof}`, "--no-first-run", "--no-default-browser-check", "--new-window", "--window-size=900,600", "--ignore-certificate-errors", `${EDGE}/${slug}`],
  { stdio: "ignore" },
);
const t0 = Date.now();
while (!hits.some((h) => /Edg\//.test(h.ua) || h.ua.includes("Mozilla")) && Date.now() - t0 < 25000) await sleep(300);
result.steps.edgeNormal = { reachedDestination: hits.some((h) => h.path === `/${slug}` && h.ua.includes("Mozilla")), hits: hits.length };
await sleep(1000);
spawnSync("taskkill", ["/PID", String(edge.pid), "/T", "/F"], { stdio: "ignore" });
await sleep(1500);
spawnSync("powershell", ["-NoProfile", "-Command", `Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*${path.basename(prof)}*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }`], { stdio: "ignore" });
await sleep(500);
try { rmSync(prof, { recursive: true, force: true }); } catch { /* temp dir cleanup is best effort */ }

// 2. curl -> decoy
const curl = spawnSync("curl", ["-s", "-o", "NUL", "-D", "-", "--ssl-no-revoke", "--cacert", "data/certs/ca.pem", `${EDGE}/${slug}`], { encoding: "utf8" });
result.steps.curl = { location: /^location:\s*(.*)$/im.exec(curl.stdout)?.[1]?.trim(), debug: /^x-ab-debug:\s*(.*)$/im.exec(curl.stdout)?.[1]?.trim() };

// 3. Playwright headless chromium
const hb = await chromium.launch({ headless: true });
const hctx = await hb.newContext({ ignoreHTTPSErrors: true });
const hp = await hctx.newPage();
await hp.goto(`${EDGE}/${slug}`, { waitUntil: "load" }).catch(() => {});
await sleep(2500);
result.steps.playwrightHeadless = { finalUrl: hp.url(), reachedDestination: hp.url().startsWith("http://localhost:7071") };
await hb.close();

// 4. events in ClickHouse + dashboard + feed
await sleep(4000);
result.steps.clickhouse = await ch(
  `select action, category, count() as n, round(max(risk),1) as max_risk from antibot.decision_events where link_id='${link.id}' group by action, category order by n desc`,
);
// live feed (SSE through the dashboard proxy, real API): read BEFORE any reload (the feed holds live events only)
await page.getByLabel("Live threat feed").scrollIntoViewIfNeeded();
await sleep(1500);
result.steps.liveFeed = { itemsBefore: feedBefore, itemsAfter: await page.getByTestId("feed-item").count(), texts: (await page.getByTestId("feed-item").allInnerTexts()).slice(0, 6).map((t) => t.replace(/\n+/g, " | ")) };
await page.screenshot({ path: path.join(out, "02-overview-live-feed.png"), fullPage: true });
await page.reload();
await page.getByRole("heading", { name: "Overview" }).waitFor();
await sleep(2500);
result.steps.dashboardAfter = await kpi();
await page.screenshot({ path: path.join(out, "02b-overview-counts-after.png"), fullPage: true });

await page.goto(`${DASH}/links/${link.id}`);
await page.getByRole("heading", { name: "Decision log" }).waitFor();
await sleep(1500);
const row = page.locator("tbody tr", { hasText: /Deceived|Blocked/ }).first();
await row.getByRole("button", { name: "Why?" }).click();
await page.getByTestId("decision-why").waitFor();
await sleep(500);
result.steps.why = (await page.getByTestId("decision-why").innerText()).slice(0, 900).replace(/\n+/g, " | ");
await page.screenshot({ path: path.join(out, "03-link-decision-why.png"), fullPage: true });
await browser.close();

result.destinationHits = hits.map((h) => ({ path: h.path, ua: h.ua }));
writeFileSync(path.join(out, "e2e-result.json"), JSON.stringify(result, null, 2));
console.log(JSON.stringify(result, null, 2));
dest.close();
process.exit(0);
