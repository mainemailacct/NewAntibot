/* eslint-disable @typescript-eslint/no-unused-vars -- T-027a diagnostic script (browser-context globals) */
// Fix 14 helper (T-027a): visit an isolated M2 edge with SNI (https://localhost:<port>) from several real browsers and print
// browser/version/JA4/JA3 from the edge's ClickHouse events. Edge/Chrome are normally launched (temp profile, SPKI pin flag for the dev cert,
// closed afterwards); Playwright Firefox/WebKit are stand-ins (the dev CA is not in the Firefox/OS trust store).
//   node scripts/m2-ja4-capture.mjs --port 28443 --redis redis://localhost:26379/0 --ch http://127.0.0.1:28123 --spki <b64>
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import { Redis } from "ioredis";
const arg = (k, d) => { const i = process.argv.indexOf("--" + k); return i > 0 ? process.argv[i + 1] : d; };
const PORT = arg("port", "28443"), CH = arg("ch", "http://127.0.0.1:28123"), SPKI = arg("spki", "");
const rdb = new Redis(arg("redis", "redis://localhost:26379/0"));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const run = Date.now() % 100000;
const links = [];
async function mk(slug) {
  const id = randomUUID();
  const cfg = { v: 1, id, orgId: "e2e-org", host: "_default", slug, destinationUrl: "http://127.0.0.1:1/dest", status: "active", protection: { mode: "permissive", challengeType: "none", botAction: "decoy", decoyUrl: "http://127.0.0.1:1/decoy" }, targeting: [], geoFence: null, expiresAt: null, clickCap: null, paramMode: "destination_wins", appendParams: null, fallbackUrl: null, orgDefaultDecoyUrl: null, updatedAt: new Date().toISOString() };
  await rdb.set(`ab:link:_default:${slug}`, JSON.stringify(cfg)); await rdb.set(`ab:linkid:${id}`, `_default:${slug}`);
  await rdb.publish("ab:config:events", JSON.stringify({ type: "link.upsert", host: "_default", slug, linkId: id, orgId: "e2e-org" }));
  links.push({ slug, id }); await sleep(300);
}
const url = (slug) => `https://localhost:${PORT}/${slug}`;
async function native(name, exe, slug) {
  await mk(slug);
  const dir = mkdtempSync(join(tmpdir(), "ab-ja4-"));
  const p = spawn(exe, [`--user-data-dir=${dir}`, "--no-first-run", "--no-default-browser-check", "--new-window", `--ignore-certificate-errors-spki-list=${SPKI}`, url(slug)], { stdio: "ignore" });
  await sleep(9000);
  spawnSync("taskkill", ["/PID", String(p.pid), "/T", "/F"], { stdio: "ignore" }); await sleep(1500);
  try { rmSync(dir, { recursive: true, force: true }); } catch { /* ignore */ }
  console.log("visited", name, slug);
}
const { chromium, firefox, webkit } = await import("playwright");
async function pw(name, type, slug, opts = {}) {
  await mk(slug);
  try { const b = await type.launch({ headless: true, ...opts }); const pg = await (await b.newContext({ ignoreHTTPSErrors: true })).newPage(); await pg.goto(url(slug), { waitUntil: "commit" }).catch(() => {}); await sleep(4000); await b.close(); console.log("visited", name, slug); } catch (e) { console.log("skip", name, String(e).slice(0, 100)); }
}
await native("edge", "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe", `ja4-edge-${run}`);
await native("chrome", "C:/Program Files/Google/Chrome/Application/chrome.exe", `ja4-chrome-${run}`);
await pw("playwright-firefox", firefox, `ja4-pwff-${run}`);
await pw("playwright-webkit", webkit, `ja4-pwwk-${run}`);
await sleep(3000);
const q = `SELECT slug, browser, browser_major, ja4, ja3_hash, h2_fp FROM antibot.decision_events WHERE slug LIKE 'ja4-%-${run}' AND phase='request' GROUP BY slug, browser, browser_major, ja4, ja3_hash, h2_fp ORDER BY slug FORMAT TSV`;
const r = await fetch(CH, { method: "POST", body: q, headers: { authorization: "Basic " + Buffer.from("antibot:antibot").toString("base64") } });
console.log(await r.text());
for (const l of links) { await rdb.del(`ab:link:_default:${l.slug}`, `ab:linkid:${l.id}`); }
rdb.disconnect();
