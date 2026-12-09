// M2 end-to-end demo against the RUNNING compose stack (edge 8443, api 4000, dashboard 3000, ClickHouse 8123).
//   AB_SEED_PASSWORD=... AB_HARNESS_SPKI=<b64 spki of the edge leaf> node testing/harness/src/scripts/e2e-demo-m2.mjs [outDir]
// Needs the edge dev hook AB_DEV_DEBUG=1 (decision evidence via /__ab/dev/decisions).
// Steps: create an API key in the dashboard -> create a balanced two-phase link with that key -> normally launched Edge
// (first click: sensor page -> destination; second click: clearance, no sensor) -> Playwright headless -> curl -> JS-disabled Edge
// -> dashboard (live feed, Why? with both phases, Signals, KPIs) -> TOTP enrol + login -> invite -> label one decision.
import { spawn, spawnSync } from "node:child_process";
import { createHmac } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import { chromium, webkit } from "playwright";
const NO_EDGE = process.env.E2E_NO_EDGE === "1"; // no visible browser: the normally launched Edge steps (3, 6) are skipped and a headless WebKit sensor-phase step is added

const API = "http://localhost:4000/v1";
const DASH = "http://localhost:3000";
const EDGE = "https://localhost:8443";
const PW = process.env.AB_SEED_PASSWORD;
const SPKI = process.env.AB_HARNESS_SPKI;
if (!PW || (!SPKI && !NO_EDGE)) throw new Error("AB_SEED_PASSWORD and AB_HARNESS_SPKI required");
const out = path.resolve(process.argv[2] ?? "docs/reports/m2");
mkdirSync(out, { recursive: true });
const slug = `e2e2-${Date.now().toString(36)}`;
const result = { slug, steps: {} };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const edgeExe = "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe";

const hits = [];
const dest = http.createServer((req, res) => {
  hits.push({ path: req.url, ua: (req.headers["user-agent"] ?? "").slice(0, 60), t: Date.now() });
  res.setHeader("content-type", "text/html");
  res.end("<h1 style='font-family:sans-serif'>Real destination reached</h1>");
});
await new Promise((r) => dest.listen(7071, r));

// ---- TOTP helper (RFC 6238, SHA-1, 30 s, 6 digits)
const b32 = (s) => {
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const c of s.replace(/=+$/, "").toUpperCase()) bits += A.indexOf(c).toString(2).padStart(5, "0");
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(bytes);
};
const totp = (secret, offset = 0) => {
  const step = Math.floor(Date.now() / 30000) + offset;
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(step));
  const h = createHmac("sha1", b32(secret)).update(buf).digest();
  const o = h[h.length - 1] & 15;
  return String(((h.readUInt32BE(o) & 0x7fffffff) % 1_000_000)).padStart(6, "0");
};

const ch = async (sql) => {
  const r = await fetch("http://localhost:8123/?user=antibot&password=antibot&default_format=JSONEachRow", { method: "POST", body: sql });
  return (await r.text()).trim().split("\n").filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return l; } });
};
const decisions = async (s = slug) => {
  const r = await fetch(`http://localhost:8088/__ab/dev/decisions?slug=${s}`);
  return r.ok ? await r.json() : { error: r.status };
};

// ---- dashboard session (UI)
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1360, height: 900 } });
await page.goto(`${DASH}/login`);
await page.getByLabel("Email").fill("demo@antibot.local");
await page.getByLabel("Password").fill(PW);
await page.getByRole("button", { name: "Sign in" }).click();
await page.getByRole("heading", { name: "Overview" }).waitFor();
await sleep(2500);
const kpiText = async () => (await page.locator("main").innerText()).slice(0, 600).replace(/\n+/g, " | ");
result.steps.dashboardBefore = await kpiText();
await page.screenshot({ path: path.join(out, "01-overview-before.png"), fullPage: true });

// 1. API key created in the dashboard
await page.goto(`${DASH}/api-keys`);
await page.getByRole("button", { name: "Create API key" }).first().click();
await page.getByLabel("Name").fill(`e2e-m2-${slug}`);
for (const l of await page.locator("fieldset input[type=checkbox]").all()) await l.check().catch(() => {});
await page.screenshot({ path: path.join(out, "02-api-key-create.png") });
await page.getByRole("button", { name: "Create key" }).click();
await page.getByTestId("new-key-value").waitFor();
const apiKey = (await page.getByTestId("new-key-value").innerText()).trim();
await page.screenshot({ path: path.join(out, "02b-api-key-created.png") });
result.steps.apiKey = { created: /^ab_[A-Za-z0-9]{8}_/.test(apiKey), prefix: apiKey.slice(0, 11) };
await page.getByRole("button", { name: /Done|Close/ }).first().click().catch(() => {});

// 2. balanced link with the sensor via the API key
const bearer = (p, init = {}) => fetch(`${API}${p}`, { ...init, headers: { "content-type": "application/json", authorization: `Bearer ${apiKey}`, ...(init.headers ?? {}) } });
const lres = await bearer("/links", {
  method: "POST",
  body: JSON.stringify({ destinationUrl: `http://localhost:7071/${slug}`, slug, title: "M2 E2E demo", protection: { mode: "balanced", challengeType: "invisible", botAction: "decoy", sensor: "auto" } }),
});
const link = await lres.json();
if (!link.id) throw new Error(`create link: ${lres.status} ${JSON.stringify(link)}`);
result.steps.link = { viaApiKey: true, status: lres.status, id: link.id, protection: link.protection, shortUrl: link.shortUrl };
result.steps.apiKeyOnApiKeysRoute = (await bearer("/api-keys")).status; // keys are refused on /api-keys
await sleep(1500);

const waitHits = async (n, ms = 25000) => { const t0 = Date.now(); while (hits.length < n && Date.now() - t0 < ms) await sleep(200); };
const killTree = (pid, profDir) => {
  spawnSync("taskkill", ["/PID", String(pid), "/T", "/F"], { stdio: "ignore" });
  spawnSync("powershell", ["-NoProfile", "-Command", `Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*${path.basename(profDir)}*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }`], { stdio: "ignore" });
};

if (!NO_EDGE) {
// 3. normally launched Edge (SPKI pin, temp profile)
const prof = mkdtempSync(path.join(tmpdir(), "ab-e2e2-edge-"));
const flags = [`--user-data-dir=${prof}`, "--no-first-run", "--no-default-browser-check", "--new-window", "--window-size=1000,700", `--ignore-certificate-errors-spki-list=${SPKI}`];
mkdirSync(path.join(prof, "Default"), { recursive: true });
writeFileSync(path.join(prof, "Default", "Preferences"), JSON.stringify({ browser: { has_seen_welcome_page: true } }));
const t1 = Date.now();
const edge1 = spawn(edgeExe, [...flags, `${EDGE}/${slug}`], { stdio: "ignore" });
await waitHits(1);
const firstMs = Date.now() - t1;
await sleep(1500);
const d1 = await decisions();
const second = Date.now();
spawn(edgeExe, [...flags, `${EDGE}/${slug}`], { stdio: "ignore" }); // same profile: clearance cookie present
await waitHits(2);
const secondMs = Date.now() - second;
await sleep(1200);
const d2 = await decisions();
killTree(edge1.pid, prof);
await sleep(1500);
try { rmSync(prof, { recursive: true, force: true }); } catch { /* best effort */ }
result.steps.edgeNormal = { hits: hits.length, firstClickMs: firstMs, secondClickMs: secondMs, uaOk: /Edg\//.test(hits[0]?.ua ?? "") };
result.steps.edgeDecisionsAfterFirst = d1;
result.steps.edgeDecisionsAfterSecond = d2;

}

// 4. curl -> bot action
const curl = spawnSync("curl", ["-s", "-o", "NUL", "-D", "-", "--ssl-no-revoke", "--cacert", "data/certs/ca.pem", `${EDGE}/${slug}`], { encoding: "utf8" });
result.steps.curl = { location: /^location:\s*(.*)$/im.exec(curl.stdout)?.[1]?.trim(), status: /^HTTP\S* (\d+)/m.exec(curl.stdout)?.[1] };

// 5. Playwright headless chromium
const hb = await chromium.launch({ headless: true });
const hctx = await hb.newContext({ ignoreHTTPSErrors: true });
const hp = await hctx.newPage();
await hp.goto(`${EDGE}/${slug}`, { waitUntil: "load" }).catch(() => {});
await sleep(3500);
result.steps.playwrightHeadless = { finalUrl: hp.url(), reachedDestination: hp.url().startsWith("http://localhost:7071") };
await hb.close();

// 5b. headless WebKit (Playwright) behind the dev as-ip hook with a residential test IP: passes phase 1, decided in the sensor phase
{
  const wb = await webkit.launch({ headless: true });
  const wctx = await wb.newContext({ ignoreHTTPSErrors: true, extraHTTPHeaders: { "X-AB-Test-Client-IP": process.env.E2E_TEST_IP ?? "85.4.0.10" } });
  const wp = await wctx.newPage();
  await wp.goto(`${EDGE}/${slug}`, { waitUntil: "load" }).catch(() => {});
  await sleep(3500);
  result.steps.webkitHeadlessSensorPhase = { finalUrl: wp.url(), reachedDestination: wp.url().startsWith("http://localhost:7071") };
  await wb.close();
}
if (!NO_EDGE) {
// 6. JS-disabled Edge -> nojs path
const prof2 = mkdtempSync(path.join(tmpdir(), "ab-e2e2-nojs-"));
mkdirSync(path.join(prof2, "Default"), { recursive: true });
writeFileSync(path.join(prof2, "Default", "Preferences"), JSON.stringify({ browser: { has_seen_welcome_page: true }, profile: { default_content_setting_values: { javascript: 2 } } }));
const before = hits.length;
const edge2 = spawn(edgeExe, [`--user-data-dir=${prof2}`, "--no-first-run", "--no-default-browser-check", "--new-window", "--blink-settings=scriptEnabled=false", `--ignore-certificate-errors-spki-list=${SPKI}`, `${EDGE}/${slug}`], { stdio: "ignore" });
await waitHits(before + 1, 20000);
await sleep(1500);
killTree(edge2.pid, prof2);
await sleep(1500);
try { rmSync(prof2, { recursive: true, force: true }); } catch { /* best effort */ }
result.steps.nojsEdge = { reachedDestination: hits.length > before };
}
await sleep(4000);
result.steps.decisionsAll = await decisions();

// 7. ClickHouse evidence
result.steps.clickhouse = await ch(
  `select phase, action, outcome, round(risk,1) as r, event_type, device_hash != '' as has_device_hash, sensor_ms, count() as n from antibot.decision_events where link_id='${link.id}' group by phase, action, outcome, r, event_type, has_device_hash, sensor_ms order by phase`,
);

// 8. dashboard: live feed, link decision log with the two-phase Why?, Signals, KPIs
await page.goto(DASH);
await page.getByRole("heading", { name: "Overview" }).waitFor();
await sleep(3000);
result.steps.dashboardAfter = await kpiText();
await page.screenshot({ path: path.join(out, "03-overview-kpis-live-feed.png"), fullPage: true });
result.steps.liveFeed = (await page.getByTestId("feed-item").allInnerTexts()).slice(0, 8).map((t) => t.replace(/\n+/g, " | "));

await page.goto(`${DASH}/links/${link.id}`);
await page.getByRole("heading", { name: "Decision log" }).waitFor();
await sleep(2000);
await page.screenshot({ path: path.join(out, "04-link-decision-log.png"), fullPage: true });
const whyButtons = page.getByRole("button", { name: "Why?" });
const nWhy = await whyButtons.count();
result.steps.decisionLogRows = nWhy;
let whyDone = false;
for (let i = 0; i < nWhy && !whyDone; i++) {
  await whyButtons.nth(i).click();
  await page.getByTestId("decision-why").first().waitFor();
  await sleep(600);
  const txt = await page.getByTestId("decision-why").first().innerText();
  const sensorMs = Number(((await page.getByTestId("sensor-ms").first().innerText().catch(() => "0")).match(/\d+/) ?? ["0"])[0]);
  if (sensorMs > 0) {
    result.steps.whyTwoPhase = txt.slice(0, 1400).replace(/\n+/g, " | ");
    await page.screenshot({ path: path.join(out, "05-why-two-phase.png"), fullPage: true });
    await page.getByRole("radio", { name: /Deceived|Blocked/.test(txt) ? "Bot" : "Human", exact: true }).click(); // ground truth follows the verdict of this demo row
    await page.getByLabel("Note (optional)").fill("E2E demo: ground truth follows the row verdict").catch(() => {});
    await page.getByRole("button", { name: "Save label" }).click();
    await sleep(1200);
    result.steps.label = (await page.getByTestId("label-control").innerText()).replace(/\n+/g, " | ").slice(0, 200);
    await page.screenshot({ path: path.join(out, "06-label-saved.png"), fullPage: true });
    whyDone = true;
  } else {
    await whyButtons.nth(i).click().catch(() => {});
  }
}
if (!whyDone) {
  await whyButtons.first().click().catch(() => {});
  result.steps.whyTwoPhase = "no row with sensor details found";
  await page.screenshot({ path: path.join(out, "05-why-two-phase.png"), fullPage: true });
}
await page.goto(`${DASH}/signals`);
await page.getByRole("heading", { name: "Signals" }).first().waitFor();
await sleep(2500);
await page.screenshot({ path: path.join(out, "07-signals.png"), fullPage: true });
result.steps.signalsPage = (await page.locator("main").innerText()).slice(0, 500).replace(/\n+/g, " | ");

// 9. TOTP enrol (UI) -> new session logs in with the code -> turned off again so the demo login stays simple
await page.goto(`${DASH}/security`);
await page.getByRole("button", { name: "Set up two-step verification" }).click();
await page.getByTestId("totp-secret").waitFor();
const secret = (await page.getByTestId("totp-secret").innerText()).trim();
writeFileSync(path.join(tmpdir(), "ab-e2e-totp-secret.txt"), secret); // safety copy: if the script dies, TOTP stays enabled for the demo user
await page.getByLabel("Verification code").fill(totp(secret));
await page.getByRole("button", { name: "Turn on" }).click();
await page.getByTestId("recovery-codes").waitFor();
const recovery = (await page.getByLabel("Recovery codes").locator("li").allInnerTexts()).map((s) => s.trim());
await page.screenshot({ path: path.join(out, "08-totp-enabled.png"), fullPage: true });
const ctx2 = await browser.newContext({ viewport: { width: 1360, height: 900 } });
const p2 = await ctx2.newPage();
await p2.goto(`${DASH}/login`);
await p2.getByLabel("Email").fill("demo@antibot.local");
await p2.getByLabel("Password").fill(PW);
await p2.getByRole("button", { name: "Sign in" }).click();
await p2.getByLabel("Authentication code").waitFor();
await p2.screenshot({ path: path.join(out, "09-totp-login-step.png") });
const loginStep = Math.floor(Date.now() / 30000) + 1;
await p2.getByLabel("Authentication code").fill(totp(secret, 1)); // enrolment consumed the current step; +1 skew accepted
await p2.getByRole("button", { name: /Verify|Sign in|Continue/ }).click();
await p2.getByRole("heading", { name: "Overview" }).waitFor({ timeout: 15000 });
await p2.screenshot({ path: path.join(out, "10-totp-login-ok.png") });
result.steps.totp = { enrolled: true, loginWithCode: true, recoveryCodes: recovery.length };

// 10. invite a member (UI)
await p2.goto(`${DASH}/members`);
await p2.getByRole("button", { name: "Invite member" }).click();
const invEmail = `e2e-invitee-${Date.now().toString(36)}@example.com`;
await p2.getByLabel("Email").fill(invEmail);
await p2.getByLabel("Name").fill("E2E Invitee");
await p2.getByRole("dialog").getByRole("button", { name: /Invite|Send|Create/ }).last().click();
await p2.getByTestId("invite-url").waitFor();
const inviteUrl = (await p2.getByTestId("invite-url").innerText()).trim();
await p2.screenshot({ path: path.join(out, "11-invite-created.png") });
result.steps.invite = { email: invEmail, urlShape: inviteUrl.replace(/(token|invite)=[^&]+/, "$1=<redacted>").slice(0, 120) };
await p2.getByRole("button", { name: /Done|Close/ }).first().click().catch(() => {});
await sleep(800);
await p2.screenshot({ path: path.join(out, "12-members-pending.png"), fullPage: true });

// 11. turn TOTP off again
await p2.goto(`${DASH}/security`);
await p2.getByRole("button", { name: /Turn off/ }).click();
await sleep(500);
while (Math.floor(Date.now() / 30000) < loginStep) await sleep(1000); // a code is single-use per 30 s step
await p2.getByLabel("Authentication code").fill(totp(secret, 1)).catch(() => {});
await p2.getByRole("button", { name: /Turn off|Disable|Confirm/ }).last().click().catch(() => {});
await sleep(1500);
result.steps.totp.turnedOffAgain = /Set up two-step/.test(await p2.locator("main").innerText().catch(() => ""));
await browser.close();

result.destinationHits = hits.map((h) => ({ path: h.path, ua: h.ua }));
writeFileSync(path.join(out, "e2e-result.json"), JSON.stringify(result, null, 2));
console.log(JSON.stringify(result, null, 2).slice(0, 6000));
dest.close();
process.exit(0);
