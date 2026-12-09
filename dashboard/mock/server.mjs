// Stateful mock of the ANTIBOT REST API (contracts/openapi.yaml) plus an SSE decision stream.
// Zero dependencies. Usage: MOCK_PORT=4100 node mock/server.mjs
import { createServer } from "node:http";
import { randomUUID, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { m3Decisions, m3Overview, m3Routes, m3SignalStats } from "./m3.mjs";

// Signal catalogue shipped with the contracts (GET /signals).
const catalog = JSON.parse(readFileSync(new URL("../../contracts/signal-catalog.json", import.meta.url), "utf8"));
const catalogIds = new Set(catalog.map((d) => d.id));

const PORT = Number(process.env.MOCK_PORT ?? 4100);
const EMAIL = "alice@example.com";
const PASSWORD = "correct-horse-battery";

// ---------- deterministic RNG ----------
let seed = 20261124;
const rnd = () => {
  seed = (seed * 1664525 + 1013904223) >>> 0;
  return seed / 2 ** 32;
};
const pick = (arr, weights) => {
  if (!weights) return arr[Math.floor(rnd() * arr.length)];
  const total = weights.reduce((a, b) => a + b, 0);
  let r = rnd() * total;
  for (let i = 0; i < arr.length; i++) if ((r -= weights[i]) <= 0) return arr[i];
  return arr[arr.length - 1];
};

// ---------- state ----------
const now = () => new Date().toISOString();
const mkUser = (id, email, name, role, extra = {}) => ({ id, email, name, role, orgId: "org-1", password: PASSWORD, platformRole: null, totp: null, status: "active", createdAt: "2026-10-01T09:00:00Z", ...extra });
const users = [
  mkUser("u-1", EMAIL, "Alice Martin", "owner"),
  mkUser("u-2", "dave@example.com", "Dave Keller", "owner"),
  mkUser("u-3", "erin@example.com", "Erin Roth", "viewer"),
  mkUser("u-4", "carol@example.com", "Carol Dubois", "member"),
  mkUser("u-5", "bruno@example.com", "Bruno Weber", "admin"),
  mkUser("u-9", "admin@example.com", "Pat Platform", "owner", { orgId: "org-2", platformRole: "admin" }),
];
const orgs = { "org-1": "Acme Studio", "org-2": "Platform" };
const meOf = (u) => ({ user: { id: u.id, email: u.email, name: u.name, createdAt: u.createdAt }, org: { id: u.orgId, name: orgs[u.orgId] }, role: u.role, platformRole: u.platformRole, totpEnabled: !!u.totp?.enabled });
const memberOf = (u) => ({ userId: u.id, email: u.email, name: u.name, role: u.role, status: u.status, createdAt: u.createdAt });
const loginTickets = new Map(); // ticket -> user id
const invites = new Map(); // token -> { userId, used }
let orgPooling = "consume";
let apiKeys = [{ id: "k-1", name: "Reporting script", prefix: "Xk29aPqL", scopes: ["links:read", "analytics:read"], createdAt: "2026-11-05T09:00:00Z", lastUsedAt: "2026-11-26T07:12:00Z", expiresAt: null }];
const labels = [];
const TOTP_CODE = "123456";
const randAlnum = (n) => Array.from(randomBytes(n), (b) => "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"[b % 57]).join("");

const mkLink = (slug, title, dest, extra = {}) => ({
  id: randomUUID(),
  orgId: "org-1",
  host: "_default",
  slug,
  shortUrl: `https://go.example.test/${slug}`,
  destinationUrl: dest,
  title,
  tags: [],
  status: "active",
  protection: { mode: "balanced", challengeType: "invisible", botAction: "decoy", decoyUrl: null, sensor: "auto" },
  targeting: [],
  geoFence: null,
  expiresAt: null,
  clickCap: null,
  clickCount: Math.floor(rnd() * 40000),
  paramMode: "destination_wins",
  appendParams: null,
  fallbackUrl: null,
  tracking: { clickId: false, clickIdParam: "ab_cid", beacon: false },
  canary: false,
  createdAt: new Date(Date.now() - Math.floor(rnd() * 60) * 86400000).toISOString(),
  updatedAt: now(),
  ...extra,
});

const links = [
  mkLink("spring-sale", "Spring campaign", "https://shop.example.com/spring?aff=123", { tags: ["spring", "meta"], protection: { mode: "balanced", challengeType: "pow", botAction: "decoy", decoyUrl: null, sensor: "auto" }, tracking: { clickId: true, clickIdParam: "ab_cid", beacon: true }, targeting: [{ id: "r1", priority: 20, match: { countries: ["CH", "FR"], devices: ["mobile"], os: ["ios"] }, destinationUrl: "https://apps.apple.com/app/id1234" }, { id: "r2", priority: 10, match: { os: ["android"] }, destinationUrl: "https://play.google.com/store/apps/details?id=ex" }], appendParams: { utm_source: "ab" } }),
  mkLink("newsletter-nov", "November newsletter", "https://brand.example.com/news", { protection: { mode: "permissive", challengeType: "invisible", botAction: "decoy", decoyUrl: null, sensor: "auto" } }),
  mkLink("affiliate-9", "Affiliate partner 9", "https://partner.example.net/offer?aff=9", { protection: { mode: "strict", challengeType: "invisible", botAction: "tarpit", decoyUrl: "https://example.com/", sensor: "always", overrides: { weights: { "l5.tz.geo_mismatch": 0.5, "l5.lang.geo_mismatch": 0.3 }, disabled: ["l4.webrtc.ip_mismatch"] } }, tags: ["affiliate"] }),
  mkLink("launch-event", "Launch event RSVP", "https://events.example.com/launch", { status: "paused" }),
  mkLink("black-friday", "Black Friday", "https://shop.example.com/bf", { clickCap: 50000, geoFence: { mode: "allow", countries: ["CH", "DE", "FR", "IT"] } }),
  mkLink("press-kit", "Press kit", "https://brand.example.com/press"),
  mkLink("tiktok-bio", "TikTok bio link", "https://shop.example.com/tt", { tags: ["social"] }),
  mkLink("old-promo", "Old promo", "https://shop.example.com/old", { status: "disabled", expiresAt: "2026-09-30T00:00:00Z" }),
];
let whitelist = [
  { id: "w-1", cidr: "203.0.113.0/24", note: "Zurich office", createdAt: "2026-11-02T10:00:00Z", createdBy: "u-1" },
  { id: "w-2", cidr: "198.51.100.17/32", note: "QA runner", createdAt: "2026-11-10T14:30:00Z", createdBy: "u-1" },
];
let domains = [
  { id: "d-1", host: "go.brand.example", status: "verified", verification: { recordName: "_antibot-verify.go.brand.example", recordType: "TXT", recordValue: "antibot-verify=7f3a9c2e41b8" }, defaultDecoyUrl: "https://brand.example/", createdAt: "2026-10-12T08:00:00Z", verifiedAt: "2026-10-12T08:20:00Z" },
  { id: "d-2", host: "link.studio.example", status: "pending", verification: { recordName: "_antibot-verify.link.studio.example", recordType: "TXT", recordValue: "antibot-verify=b21d08f6c9a3" }, defaultDecoyUrl: null, createdAt: "2026-11-20T08:00:00Z", verifiedAt: null },
];
let reports = [
  { id: "a-1", url: "https://go.example.test/affiliate-9", reason: "phishing", details: "Looks like a bank login page after redirect.", status: "open", createdAt: "2026-11-23T12:00:00Z" },
  { id: "a-2", url: "https://go.example.test/tiktok-bio", reason: "spam", details: null, status: "open", createdAt: "2026-11-22T09:10:00Z" },
  { id: "a-4", url: "https://evil.example.net/login", reason: "phishing", details: "Not one of our short links.", status: "open", createdAt: "2026-11-24T08:00:00Z" },
  { id: "a-3", url: "https://go.example.test/press-kit", reason: "other", details: "False alarm from a colleague.", status: "dismissed", createdAt: "2026-11-15T17:45:00Z" },
];

// ---------- decision generation ----------
const CATS = ["datacenter", "headless", "residential_proxy", "click_farm", "tor", "automation_tool", "known_bad", "unknown_bot"];
const SIGNALS = {
  datacenter: [["l1.asn.datacenter", 1, 2.4], ["l2.headers.order_mismatch", 2, 0.9]],
  headless: [["l2.ua.automation_tool", 2, 2.8], ["l2.secfetch.missing", 2, 1.1], ["l1.tls.automation_lib", 1, 1.6]],
  residential_proxy: [["l1.proxy.fp_diversity", 1, 1.9], ["l1.proxy.ip_churn", 1, 1.4]],
  click_farm: [["l1.proxy.velocity", 1, 2.1], ["l1.proxy.session_burst", 1, 1.5]],
  tor: [["l1.ip.tor_exit", 1, 3.2]],
  automation_tool: [["l2.ua.automation_tool", 2, 3.5], ["l1.tls.ua_mismatch", 1, 1.2]],
  known_bad: [["l1.ip.known_bad", 1, 3.0], ["l1.ip.flagged", 1, 1.3]],
  unknown_bot: [["l2.ch.inconsistent", 2, 1.4], ["l1.tcp.os_mismatch", 1, 1.0]],
};
const COUNTRIES = ["CH", "US", "DE", "FR", "GB", "IT", "NL", "ES", "BR", "IN", "SG", "CA"];
const BROWSERS = ["chrome", "safari", "firefox", "edge", "samsung", "other"];
const OSES = ["windows", "macos", "ios", "android", "linux", "other"];
const DEVICES = ["mobile", "desktop", "tablet", "bot"];

function makeDecision(link, atMs = Date.now()) {
  const r = rnd();
  let action, category = "", signals = [], risk, isHuman = false;
  if (r < 0.04) {
    action = "WHITELIST"; risk = 2; isHuman = true;
  } else if (r < 0.66) {
    action = "ALLOW"; isHuman = true; risk = 3 + rnd() * 30;
    signals = [["l1.asn.residential", 1, -(0.6 + rnd())], ["l1.tls.browser_match", 1, -(0.4 + rnd() * 0.5)]];
    if (rnd() < 0.3) signals.push(["l2.secfetch.missing", 2, 0.3 + rnd() * 0.4]);
  } else if (r < 0.74) {
    action = "CHALLENGE"; risk = 48 + rnd() * 30;
    signals = [["l1.asn.mobile", 1, -0.4], ["l1.proxy.velocity", 1, 0.8 + rnd()], ["l2.ch.inconsistent", 2, 0.6 + rnd() * 0.6]];
  } else {
    category = pick(CATS, [30, 18, 12, 6, 8, 12, 6, 8]);
    action = link.protection.botAction === "decoy" ? "DECEIVE" : "BLOCK";
    risk = 82 + rnd() * 17;
    signals = (SIGNALS[category] ?? []).map(([id, layer, pts]) => [id, layer, pts * (0.8 + rnd() * 0.4)]);
    if (rnd() < 0.5) signals.push(["l1.asn.residential", 1, -0.3]);
  }
  return {
    event_id: randomUUID(),
    event_type: "decision",
    phase: "request",
    ts: new Date(atMs).toISOString(),
    request_id: randomUUID().slice(0, 12),
    link_id: link.id,
    slug: link.slug,
    action,
    outcome: action === "ALLOW" || action === "WHITELIST" ? "destination" : action === "DECEIVE" ? "decoy" : action === "CHALLENGE" ? "challenge" : "block",
    dest_host: "shop.example.com",
    risk: Math.round(risk * 10) / 10,
    log_odds: Math.round((Math.log(risk / (100 - risk))) * 100) / 100,
    mode: link.protection.mode,
    category,
    is_human: isHuman,
    verified_agent: false,
    whitelisted: action === "WHITELIST",
    country: pick(COUNTRIES, [26, 18, 12, 8, 8, 6, 5, 4, 4, 3, 3, 3]),
    asn: 3000 + Math.floor(rnd() * 60000),
    asn_class: category === "datacenter" ? "datacenter" : pick(["residential", "mobile", "business"]),
    device_type: category === "headless" ? "bot" : pick(DEVICES, [55, 38, 5, 2]),
    os: pick(OSES, [34, 20, 22, 16, 6, 2]),
    browser: pick(BROWSERS, [52, 24, 8, 8, 5, 3]),
    ip_hash: randomUUID().replaceAll("-", "").slice(0, 32),
    ja4: "t13d1516h2_8daaf6152771_" + randomUUID().slice(0, 12),
    degraded: rnd() < 0.03 ? ["l1tcp"] : [],
    signals: signals.map(([id, layer, points]) => ({ id, layer, score: Math.min(1, Math.abs(points) / 3), conf: 0.9, weight: points / 0.9, points: Math.round(points * 100) / 100 })),
  };
}

// ---------- two-phase (sensor) decisions ----------
const SENSOR_BUILD = "b7c1e2";
const sig = (id, points) => {
  const def = catalog.find((d) => d.id === id);
  return { id, layer: def?.layer ?? Number(id[1]), score: Math.min(1, Math.abs(points) / 3), conf: 0.9, weight: points / 0.9, points: Math.round(points * 100) / 100 };
};
const sensorOn = (link, req) => {
  const p = link.protection;
  if (p.challengeType === "none" || p.sensor === "off") return false;
  const mode = p.sensor === "auto" || !p.sensor ? (p.mode === "permissive" ? "adaptive" : "always") : p.sensor;
  if (req.action === "CHALLENGE") return true;
  return mode === "always" && req.action === "ALLOW";
};

/** Sensor-phase event for a request that was served the sensor page (null = never reported back, i.e. unresolved). */
function sensorOf(req, link) {
  if (rnd() < 0.08) return null;
  const caught = req.action === "CHALLENGE" ? rnd() < 0.42 : rnd() < 0.12;
  let added, action, category = "", isHuman = !caught, risk;
  if (caught) {
    category = pick(["headless", "automation_tool", "unknown_bot", "click_farm"], [50, 20, 20, 10]);
    action = link.protection.botAction === "decoy" ? "DECEIVE" : "BLOCK";
    added = [sig("l3.auto.webdriver", 4.5 * (0.9 + rnd() * 0.2)), sig("l3.headless.artifacts", 2.1), sig("l4.gpu.software_renderer", 1.4)];
    if (rnd() < 0.5) added.push(sig("l5.tz.geo_mismatch", 0.8), sig("l5.ua.js_mismatch", 1.1));
    risk = 94 + rnd() * 5;
  } else {
    action = "ALLOW";
    added = [sig("l4.device.good_history", -(0.5 + rnd() * 0.4)), sig("l3.sensor.incomplete", 0)];
    if (rnd() < 0.2) added.push(sig("l5.tz.geo_mismatch", 0.7 + rnd() * 0.3), sig("l5.lang.header_mismatch", 0.4));
    risk = Math.max(2, req.risk * (req.action === "CHALLENGE" ? 0.35 : 0.6));
  }
  return {
    ...req,
    event_id: randomUUID(),
    event_type: caught ? "challenge_fail" : "challenge_pass",
    phase: "sensor",
    action,
    outcome: caught ? "decoy" : "destination",
    risk: Math.round(risk * 10) / 10,
    category,
    is_human: isHuman,
    sensor_ms: 260 + Math.floor(rnd() * 1100),
    sensor_build: SENSOR_BUILD,
    device_hash: randomBytes(16).toString("hex"),
    ts: new Date(new Date(req.ts).getTime() + 900 + Math.floor(rnd() * 1800)).toISOString(),
    signals: [...req.signals, ...added],
    _added: added,
  };
}

/** Decision-log entry: the request-phase event with its sensor-phase event merged (final verdict + both signal sets). */
function mergeEntry(req, sensor) {
  if (!sensor) return req;
  const { _added, ...s } = sensor;
  return { ...s, event_id: req.event_id, ts: req.ts, request_action: req.action, request_risk: req.risk, request_signals: req.signals, sensor_signals: _added, sensor_event_id: sensor.event_id };
}

function makeRequest(link, atMs = Date.now()) {
  const req = makeDecision(link, atMs);
  if (!sensorOn(link, req)) return { req, sensor: null, entry: req };
  req.outcome = "sensor";
  const sensor = sensorOf(req, link);
  return { req, sensor, entry: mergeEntry(req, sensor) };
}

const decisions = [];
for (let i = 0; i < 400; i++) {
  const pool = links.filter((l) => l.slug !== "launch-event"); // the paused demo link only holds the static M3 entries
  const link = pool[Math.floor(rnd() * pool.length)];
  decisions.push(makeRequest(link, Date.now() - i * 53_000 - 90_000).entry);
}
decisions.unshift(...m3Decisions(links.find((l) => l.slug === "launch-event")));
// decisions is newest first

// ---------- analytics ----------
function scale(from, to) {
  const span = Math.max(1, new Date(to).getTime() - new Date(from).getTime());
  return span / 86_400_000;
}
function range(q) {
  const to = q.get("to") ?? now();
  const from = q.get("from") ?? new Date(Date.now() - 86_400_000).toISOString();
  return { from, to, days: scale(from, to) };
}
function linkFactor(q) {
  const id = q.get("linkId");
  if (!id) return 1;
  const i = links.findIndex((l) => l.id === id);
  return i < 0 ? 0.1 : 0.45 / (1 + i * 0.5);
}
function overview(q) {
  const { from, to, days } = range(q);
  const f = linkFactor(q);
  const clicks = Math.round(14_000 * days * f * (0.9 + 0.2 * Math.sin(days)));
  const human = Math.round(clicks * 0.742);
  const bots = Math.round(clicks * 0.168);
  const challenged = Math.round(clicks * 0.058);
  const whitelisted = Math.round(clicks * 0.019);
  const verifiedAgents = Math.round(clicks * 0.013);
  const weights = { datacenter: 30, headless: 18, residential_proxy: 12, click_farm: 6, tor: 8, automation_tool: 12, known_bad: 6, unknown_bot: 8 };
  const wsum = Object.values(weights).reduce((a, b) => a + b, 0);
  const botsByCategory = Object.fromEntries(Object.entries(weights).map(([k, w]) => [k, Math.round((bots * w) / wsum)]));
  return { from, to, totals: { clicks, human, bots, challenged, challengedPassed: Math.round(challenged * 0.6), whitelisted, verifiedAgents, unresolved: Math.round(clicks * 0.021), sensorChecked: Math.round(clicks * 0.64) }, botsByCategory, humanRate: clicks ? human / clicks : 0 };
}
function timeseries(q) {
  const { from, to } = range(q);
  const step = { minute: 60_000, hour: 3_600_000, day: 86_400_000 }[q.get("interval")] ?? 3_600_000;
  const f = linkFactor(q);
  const start = Math.floor(new Date(from).getTime() / step) * step;
  const end = new Date(to).getTime();
  const items = [];
  for (let t = start, i = 0; t < end && items.length < 1500; t += step, i++) {
    const hour = new Date(t).getUTCHours();
    const diurnal = 0.55 + 0.45 * Math.sin(((hour - 6) / 24) * Math.PI * 2);
    const perHour = 600 * f;
    const base = step >= 86_400_000 ? perHour * 24 * 0.75 : perHour * (step / 3_600_000) * diurnal;
    const noise = 0.85 + 0.3 * Math.abs(Math.sin(i * 12.9898));
    const total = Math.max(0, Math.round(base * noise));
    const bot = Math.round(total * (0.14 + 0.06 * Math.sin(i / 5)));
    const challenged = Math.round(total * 0.055);
    items.push({ t: new Date(t).toISOString(), total, human: total - bot - challenged, bot, challenged });
  }
  return { items };
}
function breakdown(q) {
  const dim = q.get("dimension");
  const total = overview(q).totals.clicks;
  const sets = {
    country: [["CH", 24], ["US", 19], ["DE", 12], ["FR", 10], ["GB", 8], ["IT", 6], ["NL", 5], ["ES", 4], ["BR", 4], ["IN", 3], ["SG", 3], ["CA", 2]],
    device_type: [["mobile", 56], ["desktop", 36], ["tablet", 5], ["bot", 3]],
    os: [["ios", 28], ["windows", 27], ["android", 24], ["macos", 14], ["linux", 5], ["other", 2]],
    browser: [["chrome", 48], ["safari", 31], ["firefox", 8], ["edge", 7], ["samsung", 4], ["other", 2]],
    category: CATS.map((c) => [c, 10]),
    asn_class: [["residential", 52], ["mobile", 26], ["business", 8], ["datacenter", 14]],
    action: [["ALLOW", 62], ["DECEIVE", 12], ["CHALLENGE", 8], ["BLOCK", 6], ["WHITELIST", 12]],
  }[dim];
  if (!sets) return null;
  const sum = sets.reduce((a, [, w]) => a + w, 0);
  return { items: sets.map(([key, w], i) => { const t = Math.round((total * w) / sum); const botShare = dim === "device_type" && key === "bot" ? 1 : 0.1 + ((i * 7) % 5) * 0.04; const bot = Math.round(t * botShare); return { key, total: t, human: t - bot, bot }; }) };
}

function signalStats(q) {
  const finals = Math.max(1, Math.round(overview(q).totals.clicks * 0.97));
  const rows = [];
  for (const d of catalog) {
    let h = 0;
    for (let i = 0; i < d.id.length; i++) h = (h * 31 + d.id.charCodeAt(i)) >>> 0;
    const u = (h % 1000) / 1000;
    const base = d.defaultWeight < 0 ? 0.22 * u + 0.08 : d.veto === "bot" ? 0.03 * u : 0.01 + 0.2 * u * u;
    if (d.layer >= 6 || (h % 11 === 0)) continue; // a few signals never fired in this period
    const hits = Math.round(finals * base);
    if (hits === 0) continue;
    const sensorShare = d.layer >= 3 ? 1 : 0.35 + 0.3 * u;
    const sensor = Math.round(hits * sensorShare);
    const split = d.defaultWeight < 0 ? [0.85, 0.1, 0.03, 0.02] : d.veto === "bot" ? [0.02, 0.1, 0.5, 0.38] : [0.3, 0.2, 0.3, 0.2];
    const acts = ["ALLOW", "CHALLENGE", "DECEIVE", "BLOCK"];
    rows.push({ signalId: d.id, layer: d.layer, hits, hitRate: hits / finals, avgPoints: Math.round(d.defaultWeight * (0.55 + 0.35 * u) * 100) / 100, byAction: Object.fromEntries(acts.map((a, i) => [a, Math.round(hits * split[i])])), byPhase: { request: hits - sensor, sensor } });
  }
  return [...rows, ...m3SignalStats(finals)];
}

// ---------- http helpers ----------
const json = (res, status, body, headers = {}) => {
  res.writeHead(status, { "content-type": "application/json", ...headers });
  res.end(body === undefined ? "" : JSON.stringify(body));
};
const err = (res, status, code, message, details = {}) => json(res, status, { error: { code, message, details } });
const readBody = (req) =>
  new Promise((resolve) => {
    let b = "";
    req.on("data", (c) => (b += c));
    req.on("end", () => {
      try { resolve(b ? JSON.parse(b) : {}); } catch { resolve(null); }
    });
  });
const sessionUser = (req) => {
  const c = (req.headers.cookie ?? "").split(/;\s*/).find((x) => x.startsWith("ab_session="));
  const id = c?.slice("ab_session=".length);
  return users.find((u) => u.id === id && u.status === "active") ?? null;
};
const cookie = (u) => ({ "set-cookie": `ab_session=${u.id}; Path=/; HttpOnly; SameSite=Lax` });
const isAdminRole = (u) => u.role === "owner" || u.role === "admin";
const canManage = (actor, target) => actor === "owner" || (actor === "admin" && (target === "member" || target === "viewer"));
const fakeQr = (text, size = 176) => {
  const cells = 25;
  let rects = "";
  for (let y = 0; y < cells; y++) for (let x = 0; x < cells; x++) {
    const finder = (x < 7 && y < 7) || (x >= cells - 7 && y < 7) || (x < 7 && y >= cells - 7);
    const edge = (v) => v === 0 || v === 6 || v === cells - 7 || v === cells - 1;
    const bit = finder ? (edge(x) || edge(y) || ((x % (cells - 7)) >= 2 && (x % (cells - 7)) <= 4 && (y % (cells - 7)) >= 2 && (y % (cells - 7)) <= 4)) : ((x * 31 + y * 17 + x * y * text.length) % 5) < 2;
    if (bit) rects += `<rect x="${x}" y="${y}" width="1" height="1"/>`;
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="-2 -2 ${cells + 4} ${cells + 4}" width="${size}" height="${size}"><rect x="-2" y="-2" width="${cells + 4}" height="${cells + 4}" fill="#fff"/><g fill="#000">${rects}</g></svg>`;
};
const validUrl = (s) => { try { const u = new URL(s); return u.protocol === "https:" || u.protocol === "http:"; } catch { return false; } };

function paginate(items, q) {
  const limit = Math.min(200, Number(q.get("limit") ?? 50));
  const start = Number(q.get("cursor") ?? 0);
  const slice = items.slice(start, start + limit);
  return { items: slice, nextCursor: start + limit < items.length ? String(start + limit) : null };
}

function validateLinkBody(b, creating) {
  const d = {};
  if (creating && !b.destinationUrl) d.destinationUrl = "required";
  if (b.destinationUrl !== undefined && !validUrl(b.destinationUrl)) d.destinationUrl = "must be an absolute http(s) URL";
  if (b.slug !== undefined && !/^[A-Za-z0-9_-]{3,64}$/.test(b.slug)) d.slug = "invalid slug";
  const ov = b.protection?.overrides;
  if (ov) {
    for (const [id, w] of Object.entries(ov.weights ?? {})) {
      if (!catalogIds.has(id)) d.overrides = `unknown signal ${id}`;
      else if (typeof w !== "number" || w < -5 || w > 5) d.overrides = `weight for ${id} must be between -5 and 5`;
    }
    for (const id of ov.disabled ?? []) if (!catalogIds.has(id)) d.overrides = `unknown signal ${id}`;
  }
  if (b.clickCap != null && (!Number.isInteger(b.clickCap) || b.clickCap < 1)) d.clickCap = "must be >= 1";
  return d;
}

// ---------- SSE ----------
const clients = new Set();
function emitDecision() {
  const active = links.filter((l) => l.status === "active");
  const { req, sensor, entry } = makeRequest(active[Math.floor(rnd() * active.length)] ?? links[0]);
  decisions.unshift(sensor ? req : entry);
  decisions.length = Math.min(decisions.length, 2000);
  const send = (d) => { const { _added, ...ev } = d; const frame = `event: decision
id: ${ev.event_id}
data: ${JSON.stringify(ev)}

`; for (const c of clients) c.write(frame); };
  send(req);
  if (sensor) {
    // The sensor-phase event follows the request-phase event with the same request_id.
    setTimeout(() => {
      const i = decisions.findIndex((d) => d.event_id === req.event_id);
      if (i >= 0) decisions[i] = entry;
      send(sensor);
    }, 1200 + Math.floor(rnd() * 1200));
  }
}
setInterval(emitDecision, Number(process.env.MOCK_SSE_MS ?? 900));
setInterval(() => { for (const c of clients) c.write(": heartbeat\n\n"); }, 15_000);

// ---------- routes ----------
const server = createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", "http://mock");
  const path = url.pathname.replace(/^\/v1/, "");
  const q = url.searchParams;
  const m = req.method ?? "GET";
  let mm;

  if (path === "/healthz") return json(res, 200, { status: "ok", deps: { postgres: "ok", redis: "ok", clickhouse: "ok", nats: "ok" } });

  if (m === "POST" && path === "/auth/login") {
    const b = await readBody(req);
    if (!b) return err(res, 400, "bad_request", "Invalid JSON");
    const u = users.find((x) => x.email === b.email && x.status === "active");
    if (!u || u.password !== b.password) return err(res, 401, "unauthorized", "Wrong email or password");
    if (u.totp?.enabled) {
      const ticket = randomBytes(24).toString("hex");
      loginTickets.set(ticket, u.id);
      return json(res, 200, { totpRequired: true, loginTicket: ticket });
    }
    return json(res, 200, meOf(u), cookie(u));
  }
  if (m === "POST" && path === "/auth/login/totp") {
    const b = await readBody(req);
    const u = users.find((x) => x.id === loginTickets.get(b?.loginTicket));
    if (!u) return err(res, 401, "unauthorized", "Login expired. Sign in again.");
    const rc = b.recoveryCode ? u.totp.recovery.indexOf(String(b.recoveryCode).toLowerCase()) : -1;
    if (rc >= 0) u.totp.recovery.splice(rc, 1);
    else if (b.code !== TOTP_CODE) return err(res, 401, "invalid_code", "That code is not valid. Check the time on your device and try again.");
    loginTickets.delete(b.loginTicket);
    return json(res, 200, meOf(u), cookie(u));
  }
  if (m === "POST" && path === "/auth/accept-invite") {
    const b = await readBody(req);
    const inv = invites.get(b?.token);
    if (!inv) return err(res, 404, "not_found", "Invitation not found");
    if (inv.used) return err(res, 409, "conflict", "Invitation already used");
    if (!b.password || b.password.length < 10 || !b.name) return err(res, 400, "bad_request", "Invalid details");
    const u = users.find((x) => x.id === inv.userId);
    Object.assign(u, { name: b.name, password: b.password, status: "active" });
    inv.used = true;
    return json(res, 200, meOf(u), cookie(u));
  }
  if (m === "POST" && path === "/auth/register") {
    const b = await readBody(req);
    if (!b || !b.email || !b.password || b.password.length < 10 || !b.name || !b.orgName) return err(res, 400, "bad_request", "Invalid registration details");
    if (users.some((x) => x.email === b.email)) return err(res, 409, "conflict", "An account with this email already exists");
    return json(res, 201, meOf(users[0]), cookie(users[0]));
  }
  if (m === "POST" && path === "/auth/logout") {
    res.writeHead(204, { "set-cookie": "ab_session=; Path=/; Max-Age=0; HttpOnly" });
    return res.end();
  }
  if (path === "/abuse/reports" && m === "POST") {
    const b = await readBody(req);
    if (!b?.url || !b?.reason) return err(res, 400, "bad_request", "url and reason required");
    const r = { id: "a-" + randomUUID().slice(0, 6), url: b.url, reason: b.reason, details: b.details ?? null, status: "open", createdAt: now() };
    reports.unshift(r);
    return json(res, 201, r);
  }

  const user = sessionUser(req);
  if (!user) return err(res, 401, "unauthorized", "Authentication required");
  const forbid = () => err(res, 403, "forbidden", "Your role does not allow this");

  if (m === "GET" && path === "/auth/me") return json(res, 200, meOf(user));

  // TOTP
  if (path === "/auth/totp/setup" && m === "POST") {
    if (user.totp?.enabled) return err(res, 409, "conflict", "Two-step verification is already enabled");
    user.totp = { enabled: false, secret: "JBSWY3DPEHPK3PXP", recovery: [] };
    const otpauthUrl = `otpauth://totp/ANTIBOT:${encodeURIComponent(user.email)}?secret=${user.totp.secret}&issuer=ANTIBOT`;
    return json(res, 200, { secret: user.totp.secret, otpauthUrl, qrSvg: fakeQr(otpauthUrl) });
  }
  if (path === "/auth/totp/enable" && m === "POST") {
    const b = await readBody(req);
    if (!user.totp) return err(res, 409, "conflict", "Start setup first");
    if (b?.code !== TOTP_CODE) return err(res, 401, "invalid_code", "That code is not valid. Check the time on your device and try again.");
    user.totp.enabled = true;
    user.totp.recovery = Array.from({ length: 10 }, () => [0, 1, 2, 3].map(() => randAlnum(4).toLowerCase()).join("-"));
    return json(res, 200, { recoveryCodes: user.totp.recovery });
  }
  if (path === "/auth/totp/disable" && m === "POST") {
    const b = await readBody(req);
    const rc = b?.recoveryCode && user.totp ? user.totp.recovery.indexOf(String(b.recoveryCode).toLowerCase()) : -1;
    if (rc < 0 && b?.code !== TOTP_CODE) return err(res, 401, "invalid_code", "That code is not valid. Check the time on your device and try again.");
    user.totp = null;
    res.writeHead(204);
    return res.end();
  }

  // organisation (T-052): pooling mode
  if (path === "/org" && m === "GET") return json(res, 200, { id: user.orgId, name: "Acme", pooling: orgPooling });
  if (path === "/org" && m === "PATCH") {
    if (!isAdminRole(user)) return forbid();
    const b = await readBody(req);
    if (!b || !["off", "consume", "contribute"].includes(b.pooling)) return err(res, 400, "bad_request", "pooling must be off, consume or contribute");
    orgPooling = b.pooling;
    return json(res, 200, { id: user.orgId, name: "Acme", pooling: orgPooling });
  }

  // members
  if (path === "/org/members" && m === "GET") {
    if (!isAdminRole(user)) return forbid();
    return json(res, 200, paginate(users.filter((u) => u.orgId === user.orgId).map(memberOf), q));
  }
  if (path === "/org/members" && m === "POST") {
    if (!isAdminRole(user)) return forbid();
    const b = await readBody(req);
    if (!b?.email || !b?.name || !["owner", "admin", "member", "viewer"].includes(b.role)) return err(res, 400, "bad_request", "email, name and role are required");
    if (!canManage(user.role, b.role)) return forbid();
    if (users.some((u) => u.email === b.email && u.status === "active")) return err(res, 409, "already_registered", "This email already has an account");
    let u = users.find((x) => x.email === b.email);
    if (!u) {
      u = mkUser("u-" + randomUUID().slice(0, 6), b.email, b.name, b.role, { password: "!", status: "invited", orgId: user.orgId, createdAt: now() });
      users.push(u);
    }
    Object.assign(u, { name: b.name, role: b.role });
    const token = randomBytes(24).toString("hex");
    invites.set(token, { userId: u.id, used: false });
    const origin = req.headers.origin ?? `http://${req.headers.host}`;
    return json(res, 201, { member: memberOf(u), inviteUrl: `${origin}/accept-invite?token=${token}` });
  }
  mm = path.match(/^\/org\/members\/([^/]+)$/);
  if (mm) {
    if (!isAdminRole(user)) return forbid();
    const t = users.find((u) => u.id === mm[1] && u.orgId === user.orgId);
    if (!t) return err(res, 404, "not_found", "Member not found");
    if (!canManage(user.role, t.role)) return forbid();
    const owners = users.filter((u) => u.orgId === user.orgId && u.role === "owner" && u.status === "active");
    if (m === "PATCH") {
      const b = await readBody(req);
      if (!["owner", "admin", "member", "viewer"].includes(b?.role)) return err(res, 400, "bad_request", "Invalid role");
      if (!canManage(user.role, b.role)) return forbid();
      if (t.role === "owner" && b.role !== "owner" && owners.length <= 1) return err(res, 409, "last_owner", "An organisation needs at least one owner");
      t.role = b.role;
      return json(res, 200, memberOf(t));
    }
    if (m === "DELETE") {
      if (t.role === "owner" && owners.length <= 1) return err(res, 409, "last_owner", "An organisation needs at least one owner");
      users.splice(users.indexOf(t), 1);
      res.writeHead(204);
      return res.end();
    }
  }

  // api keys
  if (path === "/api-keys" && m === "GET") return isAdminRole(user) ? json(res, 200, paginate(apiKeys, q)) : forbid();
  if (path === "/api-keys" && m === "POST") {
    if (!isAdminRole(user)) return forbid();
    const b = await readBody(req);
    const allowed = ["links:read", "links:write", "analytics:read", "whitelist:write"];
    if (!b?.name || !Array.isArray(b.scopes) || b.scopes.length === 0 || !b.scopes.every((x) => allowed.includes(x))) return err(res, 400, "bad_request", "name and valid scopes are required");
    const prefix = randAlnum(8);
    const k = { id: "k-" + randomUUID().slice(0, 6), name: b.name, prefix, scopes: b.scopes, createdAt: now(), lastUsedAt: null, expiresAt: b.expiresAt ?? null };
    apiKeys.unshift(k);
    return json(res, 201, { apiKey: k, key: `ab_${prefix}_${randAlnum(32)}` });
  }
  mm = path.match(/^\/api-keys\/([^/]+)$/);
  if (mm && m === "DELETE") {
    if (!isAdminRole(user)) return forbid();
    if (!apiKeys.some((k) => k.id === mm[1])) return err(res, 404, "not_found", "Key not found");
    apiKeys = apiKeys.filter((k) => k.id !== mm[1]);
    res.writeHead(204);
    return res.end();
  }

  // platform admin
  if (path === "/admin/abuse/reports" && m === "GET") {
    if (user.platformRole !== "admin") return forbid();
    const status = q.get("status");
    const host = (q.get("host") ?? "").toLowerCase();
    const hostOf = (u) => { try { return new URL(u).hostname.toLowerCase(); } catch { return ""; } };
    const withOrg = (r) => { const l = links.find((x) => r.url.endsWith("/" + x.slug)); return { ...r, orgId: l ? "9b2f7d54-1c3e-4f6a-8a55-2f1d4b7c6e10" : null, linkId: l?.id ?? null }; };
    return json(res, 200, paginate(reports.filter((r) => (!status || r.status === status) && (!host || hostOf(r.url) === host)).map(withOrg), q));
  }
  mm = path.match(/^\/admin\/abuse\/reports\/([^/]+)$/);
  if (mm && m === "PATCH") {
    if (user.platformRole !== "admin") return forbid();
    const b = await readBody(req);
    const r = reports.find((x) => x.id === mm[1]);
    if (!r) return err(res, 404, "not_found", "Not found");
    if (!["open", "actioned", "dismissed"].includes(b?.status)) return err(res, 400, "bad_request", "Invalid status");
    r.status = b.status;
    if (b.status === "actioned") {
      const l = links.find((x) => r.url.endsWith("/" + x.slug));
      if (l) l.status = "disabled_abuse";
    }
    return json(res, 200, r);
  }

  // detection
  if (path === "/signals" && m === "GET") return json(res, 200, catalog);
  if (path === "/analytics/signals" && m === "GET") return json(res, 200, signalStats(q));
  if (path === "/analytics/labels" && m === "POST") {
    if (user.role === "viewer") return forbid();
    const b = await readBody(req);
    if (!b?.requestId || !["human", "bot"].includes(b.label)) return err(res, 400, "bad_request", "requestId and label (human|bot) are required");
    if (!decisions.some((d) => d.request_id === b.requestId)) return err(res, 404, "not_found", "Request not found");
    const l = { requestId: b.requestId, label: b.label, source: "manual", note: b.note ?? null, ts: now() };
    labels.push(l);
    return json(res, 201, l);
  }
  if (path === "/analytics/export" && m === "GET") {
    const format = q.get("format");
    if (!["csv", "json"].includes(format)) return err(res, 400, "bad_request", "format must be csv or json");
    const linkId = q.get("linkId");
    const rows = decisions.filter((d) => !linkId || d.link_id === linkId).slice(0, 500).map((d) => { const r = { ...d }; delete r.signals; delete r._added; return r; });
    if (format === "json") {
      res.writeHead(200, { "content-type": "application/json", "content-disposition": "attachment; filename=antibot-export.json" });
      return res.end(JSON.stringify(rows));
    }
    const cols = ["event_id", "request_id", "ts", "phase", "action", "risk", "category", "country", "device_hash", "sensor_ms", "sensor_build"];
    const csv = [cols.join(","), ...rows.map((r) => cols.map((c) => JSON.stringify(r[c] ?? "")).join(","))].join("\n");
    res.writeHead(200, { "content-type": "text/csv", "content-disposition": "attachment; filename=antibot-export.csv" });
    return res.end(csv);
  }

  if (m === "GET" && path === "/stream/decisions") {
    res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache", connection: "keep-alive" });
    res.write(": connected\n\n");
    clients.add(res);
    req.on("close", () => clients.delete(res));
    return;
  }

  // links
  if (path === "/links" && m === "GET") {
    const text = (q.get("q") ?? "").toLowerCase();
    const status = q.get("status");
    const list = links.filter((l) => (!status || l.status === status) && (!text || [l.slug, l.title, l.destinationUrl].some((s) => s.toLowerCase().includes(text))));
    return json(res, 200, paginate(list, q));
  }
  if (path === "/links" && m === "POST") {
    const b = await readBody(req);
    if (!b) return err(res, 400, "bad_request", "Invalid JSON");
    const details = validateLinkBody(b, true);
    if (details.overrides?.startsWith("unknown")) return err(res, 422, "unknown_signal", details.overrides);
    if (Object.keys(details).length) return err(res, 400, "bad_request", "Invalid link: " + Object.entries(details).map(([k, v]) => `${k} ${v}`).join("; "), details);
    if (new URL(b.destinationUrl).hostname.endsWith("blocked.example")) return err(res, 422, "destination_rejected", "Destination is blocked by screening");
    const slug = b.slug ?? randomUUID().slice(0, 7);
    if (links.some((l) => l.slug === slug)) return err(res, 409, "conflict", "Slug already exists");
    const link = mkLink(slug, b.title ?? "", b.destinationUrl, { ...b, slug, clickCount: 0, createdAt: now() });
    const pmode = b.protection?.mode ?? "balanced";
    link.protection = { mode: pmode, challengeType: pmode === "permissive" ? "invisible" : "pow", botAction: "decoy", decoyUrl: null, ...(b.protection ?? {}) };
    link.tracking = { clickId: false, clickIdParam: "ab_cid", beacon: false, ...(b.tracking ?? {}) };
    link.canary = b.canary === true;
    links.unshift(link);
    return json(res, 201, link);
  }
  mm = path.match(/^\/links\/([^/]+)(\/qr)?$/);
  if (mm) {
    const link = links.find((l) => l.id === mm[1]);
    if (!link) return err(res, 404, "not_found", "Link not found");
    if (mm[2] && m === "GET") {
      const size = Number(q.get("size") ?? 256);
      const cells = 25;
      let rects = "";
      const inFinder = (x, y) => {
        const fx = x < 7 ? x : x >= cells - 7 ? x - (cells - 7) : -1;
        const fy = y < 7 ? y : y >= cells - 7 ? y - (cells - 7) : -1;
        if (fx < 0 || fy < 0 || (x >= 7 && y >= 7) || (x >= cells - 7 && y >= cells - 7)) return null;
        return fx === 0 || fx === 6 || fy === 0 || fy === 6 || (fx >= 2 && fx <= 4 && fy >= 2 && fy <= 4);
      };
      for (let y = 0; y < cells; y++) for (let x = 0; x < cells; x++) {
        const f = inFinder(x, y);
        const bit = f !== null ? f : (x < 8 && y < 8) || (x >= cells - 8 && y < 8) || (x < 8 && y >= cells - 8) ? false : ((x * 31 + y * 17 + x * y * link.slug.length) % 5) < 2;
        if (bit) rects += `<rect x="${x}" y="${y}" width="1" height="1"/>`;
      }
      const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="-2 -2 ${cells + 4} ${cells + 4}" width="${size}" height="${size}"><rect x="-2" y="-2" width="${cells + 4}" height="${cells + 4}" fill="#fff"/><g fill="#000">${rects}</g></svg>`;
      res.writeHead(200, { "content-type": "image/svg+xml" });
      return res.end(svg); // mock returns SVG for png as well (browsers render it in <img>)
    }
    if (m === "GET") return json(res, 200, link);
    if (m === "PATCH") {
      const b = await readBody(req);
      if (!b || Object.keys(b).length === 0) return err(res, 400, "bad_request", "Empty update");
      const details = validateLinkBody(b, false);
      if (details.overrides?.startsWith("unknown")) return err(res, 422, "unknown_signal", details.overrides);
      if (Object.keys(details).length) return err(res, 400, "bad_request", "Invalid link: " + Object.entries(details).map(([k, v]) => `${k} ${v}`).join("; "), details);
      if (b.destinationUrl && new URL(b.destinationUrl).hostname.endsWith("blocked.example")) return err(res, 422, "destination_rejected", "Destination is blocked by screening");
      const { tracking, ...rest } = b;
      Object.assign(link, rest, { updatedAt: now() });
      if (tracking) {
        if (tracking.clickIdParam !== undefined && !/^[a-z][a-z0-9_]{1,31}$/.test(tracking.clickIdParam)) return err(res, 400, "bad_request", "Invalid link: tracking.clickIdParam invalid", { clickIdParam: "invalid" });
        if ((tracking.clickId || tracking.beacon) && Object.keys(link.appendParams ?? {}).some((k) => k.toLowerCase() === (tracking.clickIdParam ?? link.tracking.clickIdParam))) return err(res, 422, "invalid_tracking", "clickIdParam collides with an appended parameter");
        link.tracking = { ...link.tracking, ...tracking };
      }
      return json(res, 200, link);
    }
    if (m === "DELETE") {
      links.splice(links.indexOf(link), 1);
      res.writeHead(204);
      return res.end();
    }
  }

  // domains
  if (path === "/domains" && m === "GET") return json(res, 200, paginate(domains, q));
  if (path === "/domains" && m === "POST") {
    const b = await readBody(req);
    if (!b?.host || !/^([a-z0-9-]+\.)+[a-z]{2,}$/.test(b.host)) return err(res, 400, "bad_request", "Invalid host");
    if (domains.some((d) => d.host === b.host)) return err(res, 409, "conflict", "Domain already exists");
    const d = { id: "d-" + randomUUID().slice(0, 6), host: b.host, status: "pending", verification: { recordName: `_antibot-verify.${b.host}`, recordType: "TXT", recordValue: `antibot-verify=${randomUUID().replaceAll("-", "").slice(0, 12)}` }, defaultDecoyUrl: b.defaultDecoyUrl ?? null, createdAt: now(), verifiedAt: null };
    domains.unshift(d);
    return json(res, 201, d);
  }
  mm = path.match(/^\/domains\/([^/]+)(\/verify)?$/);
  if (mm) {
    const d = domains.find((x) => x.id === mm[1]);
    if (!d) return err(res, 404, "not_found", "Domain not found");
    if (mm[2] && m === "POST") {
      d.attempts = (d.attempts ?? 0) + 1;
      if (d.attempts % 2 === 0) { d.status = "verified"; d.verifiedAt = now(); } else d.status = "failed";
      return json(res, 200, d);
    }
    if (m === "DELETE") { domains = domains.filter((x) => x !== d); res.writeHead(204); return res.end(); }
  }

  // whitelist
  if (path === "/whitelist" && m === "GET") return json(res, 200, paginate(whitelist, q));
  if (path === "/whitelist" && m === "POST") {
    const b = await readBody(req);
    if (!b?.cidr) return err(res, 400, "bad_request", "cidr required");
    if (whitelist.some((w) => w.cidr === b.cidr)) return err(res, 409, "conflict", "Already whitelisted");
    const w = { id: "w-" + randomUUID().slice(0, 6), cidr: b.cidr, note: b.note ?? null, createdAt: now(), createdBy: "u-1" };
    whitelist.unshift(w);
    return json(res, 201, w);
  }
  mm = path.match(/^\/whitelist\/([^/]+)$/);
  if (mm && m === "DELETE") {
    if (!whitelist.some((w) => w.id === mm[1])) return err(res, 404, "not_found", "Not found");
    whitelist = whitelist.filter((w) => w.id !== mm[1]);
    res.writeHead(204);
    return res.end();
  }

  // analytics
  if (path === "/analytics/overview" && m === "GET") return json(res, 200, m3Overview(overview(q), q, links.find((l) => l.id === q.get("linkId"))));
  if (path === "/analytics/timeseries" && m === "GET") return q.get("interval") ? json(res, 200, timeseries(q)) : err(res, 400, "bad_request", "interval required");
  if (path === "/analytics/breakdown" && m === "GET") { const b = breakdown(q); return b ? json(res, 200, b) : err(res, 400, "bad_request", "Unknown dimension"); }
  if (path === "/analytics/decisions" && m === "GET") {
    const linkId = q.get("linkId"), action = q.get("action"), category = q.get("category");
    const list = decisions.filter((d) => (!linkId || d.link_id === linkId) && (!action || d.action === action) && (!category || d.category === category));
    return json(res, 200, paginate(list, q));
  }

  // abuse
  if (path === "/abuse/reports" && m === "GET") {
    const status = q.get("status");
    return json(res, 200, paginate(reports.filter((r) => !status || r.status === status), q));
  }
  mm = path.match(/^\/abuse\/reports\/([^/]+)$/);
  if (mm && m === "PATCH") {
    const b = await readBody(req);
    const r = reports.find((x) => x.id === mm[1]);
    if (!r) return err(res, 404, "not_found", "Not found");
    if (!["open", "actioned", "dismissed"].includes(b?.status)) return err(res, 400, "bad_request", "Invalid status");
    r.status = b.status;
    if (b.status === "actioned") {
      const l = links.find((x) => r.url.endsWith("/" + x.slug));
      if (l) l.status = "disabled_abuse";
    }
    return json(res, 200, r);
  }

  if (await m3Routes({ path, m, q, req, res, user, json, err, readBody, paginate, links, forbid, isAdminRole })) return;

  return err(res, 404, "not_found", `No mock route for ${m} ${path}`);
});

server.listen(PORT, () => console.log(`[mock-api] listening on http://localhost:${PORT} (login ${EMAIL} / ${PASSWORD})`));
