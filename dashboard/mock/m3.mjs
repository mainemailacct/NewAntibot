// Milestone 3 additions of the mock API: conversions, login risk, alerts, models, M3 overview fields and
// three static M3 decision-log entries (on the paused link `launch-event`, which the SSE generator never touches).
import { randomUUID } from "node:crypto";

const iso = (ms) => new Date(ms).toISOString();
const sig = (id, layer, points) => ({ id, layer, score: Math.min(1, Math.abs(points) / 3), conf: 0.9, weight: points / 0.9, points });

// ---------- decision log entries with every M3 field ----------
export function m3Decisions(link) {
  const t = Date.now() - 20 * 60_000;
  const base = (rid, dt) => ({
    event_type: "decision",
    ts: iso(t + dt),
    request_id: rid,
    link_id: link.id,
    slug: link.slug,
    dest_host: "events.example.com",
    mode: "balanced",
    country: "CH",
    asn: 3303,
    asn_class: "residential",
    device_type: "desktop",
    os: "windows",
    browser: "chrome",
    ip_hash: rid.padEnd(32, "0"),
    degraded: [],
  });
  const req1 = [sig("l1.proxy.velocity", 1, 1.1), sig("l2.ch.inconsistent", 2, 0.7)];
  const sens1 = [sig("l6.pointer.linear", 6, 0.9), sig("l5.tz.geo_mismatch", 5, 0.5)];
  const chal1 = [sig("l7.pow.solved", 7, 0), sig("l6.input.natural", 6, -1.3), sig("l8.nav.uniform_timing", 8, 0.4)];
  // 1: ambiguous visitor, passed PoW, shadow model, beacon + a honeypot hit on the same request
  const e1 = {
    ...base("m3-req-pass-01", 0),
    event_id: "m3-e-pass-1",
    event_type: "challenge_pass",
    phase: "challenge",
    action: "ALLOW",
    outcome: "destination",
    risk: 14.2,
    log_odds: -1.8,
    category: "",
    is_human: true,
    kid: "Zk3x9QmPaLw0Vb12cdEfGh",
    device_hash: "9f8e7d6c5b4a39281716",
    sensor_ms: 640,
    sensor_build: "b7c1e2",
    variant: 17,
    pow_ms: 820,
    model_version: "20261120-0900-abc1234",
    model_log_odds: 0.82,
    model_applied: false,
    request_action: "CHALLENGE",
    request_risk: 55.3,
    request_signals: req1,
    sensor_event_id: "m3-e-pass-s",
    sensor_signals: sens1,
    challenge_event_id: "m3-e-pass-1",
    challenge_signals: chal1,
    signals: [...req1, ...sens1, ...chal1],
    honeypot_hits: 1,
    beacon: { event_id: "m3-e-pass-b", ts: iso(t + 9_000), risk: 81.5, signals: [sig("l6.input.natural", 6, -0.8)] },
    phases: [
      { ts: iso(t), event_id: "m3-e-pass-r", event_type: "decision", phase: "request", action: "CHALLENGE", outcome: "sensor", risk: 55.3 },
      { ts: iso(t + 1_200), event_id: "m3-e-pass-s", event_type: "decision", phase: "sensor", action: "CHALLENGE", outcome: "pow", risk: 51.8 },
      { ts: iso(t + 2_900), event_id: "m3-e-pass-1", event_type: "challenge_pass", phase: "challenge", action: "ALLOW", outcome: "destination", risk: 14.2 },
      { ts: iso(t + 4_000), event_id: "m3-e-pass-h", event_type: "honeypot", phase: "challenge", action: "ALLOW", outcome: "honeypot", risk: 0 },
      { ts: iso(t + 9_000), event_id: "m3-e-pass-b", event_type: "behavior", phase: "beacon", action: "ALLOW", outcome: "destination", risk: 81.5 },
    ],
  };
  // 2: bot that fails the PoW, model applied
  const req2 = [sig("l1.asn.datacenter", 1, 2.4), sig("l2.headers.order_mismatch", 2, 0.9)];
  const sens2 = [sig("l3.auto.cdp", 3, 3.1)];
  const chal2 = [sig("l7.pow.failed", 7, 3.5), sig("l6.pointer.teleport", 6, 1.8)];
  const e2 = {
    ...base("m3-req-fail-02", 60_000),
    event_id: "m3-e-fail-1",
    event_type: "challenge_fail",
    phase: "challenge",
    action: "DECEIVE",
    outcome: "decoy",
    risk: 98.1,
    log_odds: 3.9,
    category: "headless",
    is_human: false,
    asn_class: "datacenter",
    kid: "Qq8Rt2Yu1Op7Lk4Jh6Gf3D",
    device_hash: "11aa22bb33cc44dd55ee",
    sensor_ms: 410,
    sensor_build: "b7c1e2",
    variant: 3,
    pow_ms: 95,
    model_version: "20261120-0900-abc1234",
    model_log_odds: 1.4,
    model_applied: true,
    request_action: "CHALLENGE",
    request_risk: 58.2,
    request_signals: req2,
    sensor_event_id: "m3-e-fail-s",
    sensor_signals: sens2,
    challenge_event_id: "m3-e-fail-1",
    challenge_signals: chal2,
    signals: [...req2, ...sens2, ...chal2, { id: "ml.model", layer: 0, score: 1, conf: 1, weight: 1.4, points: 1.4 }],
    honeypot_hits: 0,
    beacon: null,
    phases: [
      { ts: iso(t + 60_000), event_id: "m3-e-fail-r", event_type: "decision", phase: "request", action: "CHALLENGE", outcome: "sensor", risk: 58.2 },
      { ts: iso(t + 61_000), event_id: "m3-e-fail-s", event_type: "decision", phase: "sensor", action: "CHALLENGE", outcome: "pow", risk: 63.4 },
      { ts: iso(t + 61_400), event_id: "m3-e-fail-1", event_type: "challenge_fail", phase: "challenge", action: "DECEIVE", outcome: "decoy", risk: 98.1 },
    ],
  };
  // 3: canary click, decided in the request phase
  const req3 = [sig("l8.canary.hit", 8, 6)];
  const e3 = {
    ...base("m3-req-canary-03", 120_000),
    event_id: "m3-e-canary-1",
    phase: "request",
    action: "DECEIVE",
    outcome: "decoy",
    risk: 99.4,
    log_odds: 5.1,
    category: "unknown_bot",
    is_human: false,
    kid: "",
    variant: -1,
    pow_ms: 0,
    model_version: "",
    model_log_odds: 0,
    model_applied: false,
    signals: req3,
    honeypot_hits: 0,
    beacon: null,
    phases: [{ ts: iso(t + 120_000), event_id: "m3-e-canary-1", event_type: "decision", phase: "request", action: "DECEIVE", outcome: "decoy", risk: 99.4 }],
  };
  return [e3, e2, e1];
}

// ---------- overview additions ----------
export function m3Overview(ov, q, link) {
  const clicks = ov.totals.clicks;
  const served = Math.round(clicks * 0.045);
  const passed = Math.round(served * 0.74);
  const hasBeacon = !link || link.tracking?.beacon === true || link.slug === "spring-sale";
  ov.totals.challengeServed = served;
  ov.totals.challengePassed = passed;
  ov.totals.challengePassRate = served > 0 ? passed / served : 0;
  ov.totals.honeypotHits = Math.round(clicks * 0.0021);
  ov.totals.canaryHits = Math.round(clicks * 0.0004);
  ov.totals.clickQuality = hasBeacon
    ? { beacons: Math.round(clicks * 0.31), mean: 72.4, p50: 76, p90: 93, buckets: [{ from: 0, to: 25, count: Math.round(clicks * 0.012) }, { from: 25, to: 50, count: Math.round(clicks * 0.03) }, { from: 50, to: 75, count: Math.round(clicks * 0.09) }, { from: 75, to: null, count: Math.round(clicks * 0.178) }] }
    : null;
  return ov;
}

// ---------- signal statistics for L6-L8 ----------
export function m3SignalStats(finals) {
  const rows = [
    ["l6.pointer.linear", 6, 0.031, 1.4, { sensor: 0.4, challenge: 0.45, beacon: 0.15 }],
    ["l6.input.natural", 6, 0.17, -1.2, { sensor: 0.3, challenge: 0.5, beacon: 0.2 }],
    ["l6.events.untrusted", 6, 0.012, 2.2, { sensor: 0.5, challenge: 0.5 }],
    ["l7.pow.solved", 7, 0.044, 0, { challenge: 1 }],
    ["l7.pow.failed", 7, 0.009, 3.4, { challenge: 1 }],
    ["l7.pow.too_fast", 7, 0.004, 1.9, { challenge: 1 }],
    ["l7.key.continuity", 7, 0.12, -0.9, { sensor: 0.7, challenge: 0.3 }],
    ["l8.honeypot.hit", 8, 0.002, 6, { request: 0.5, sensor: 0.2, challenge: 0.3 }],
    ["l8.canary.hit", 8, 0.0004, 6, { request: 1 }],
    ["l8.nav.enumeration", 8, 0.006, 2.1, { request: 1 }],
  ];
  return rows.map(([signalId, layer, rate, avg, phases]) => {
    const hits = Math.max(1, Math.round(finals * rate));
    const byPhase = Object.fromEntries(Object.entries(phases).map(([k, v]) => [k, Math.round(hits * v)]));
    const neg = avg < 0;
    return { signalId, layer, hits, hitRate: hits / finals, avgPoints: avg, byAction: neg ? { ALLOW: hits } : { DECEIVE: Math.round(hits * 0.8), BLOCK: Math.round(hits * 0.2) }, byPhase };
  });
}

// ---------- conversions ----------
function conversionStats(q, links) {
  const linkId = q.get("linkId");
  const f = linkId ? 0.3 : 1;
  const humanClicks = Math.round(8200 * f), botClicks = Math.round(1500 * f), unresolved = Math.round(120 * f);
  const hc = Math.round(humanClicks * 0.0412), bc = Math.round(botClicks * 0.0053), uc = Math.round(unresolved * 0.01);
  const out = {
    totals: { clicks: humanClicks + botClicks + unresolved, conversions: hc + bc + uc, value: Math.round((hc * 47.3 + bc * 39.1) * 100) / 100, botConversions: bc },
    byVerdict: [
      { verdict: "human", clicks: humanClicks, conversions: hc, conversionRate: hc / humanClicks, value: Math.round(hc * 47.3 * 100) / 100 },
      { verdict: "bot", clicks: botClicks, conversions: bc, conversionRate: bc / botClicks, value: Math.round(bc * 39.1 * 100) / 100 },
      { verdict: "unresolved", clicks: unresolved, conversions: uc, conversionRate: uc / unresolved, value: Math.round(uc * 20 * 100) / 100 },
    ],
  };
  if (!linkId) {
    out.byLink = links.slice(0, 4).map((l, i) => ({ linkId: l.id, clicks: Math.round(4000 / (i + 1)), conversions: Math.round(160 / (i + 1)), value: Math.round(7500 / (i + 1)), botConversions: i === 0 ? 4 : i === 2 ? 2 : 0 }));
    out.botConversionList = Array.from({ length: 6 }, (_, i) => ({ requestId: `req-${1000 + i}`, linkId: links[i % 3].id, conversionId: `order-${20400 + i * 7}`, value: 29.9 + i * 6, currency: "CHF", ts: iso(Date.now() - (i + 1) * 5_400_000), source: i % 2 ? "postback" : "pixel" }));
  }
  return out;
}

// ---------- login risk ----------
function loginRiskStats() {
  const series = [];
  for (let i = 47; i >= 0; i--) {
    const spike = i >= 14 && i <= 17 ? 6 : 1;
    const attempts = Math.round((60 + 25 * Math.sin(i / 3)) * spike);
    series.push({ ts: iso(Math.floor((Date.now() - i * 3_600_000) / 3_600_000) * 3_600_000), attempts, failures: Math.round(attempts * (spike > 1 ? 0.88 : 0.12)), blocked: spike > 1 ? Math.round(attempts * 0.55) : 0 });
  }
  const sum = (k) => series.reduce((a, s) => a + s[k], 0);
  const attempts = sum("attempts"), failures = sum("failures"), blocked = sum("blocked");
  return {
    totals: { attempts, failures, successes: attempts - failures, challenged: Math.round(attempts * 0.06), blocked },
    flags: [{ flag: "stuffing", count: 412 }, { flag: "spray", count: 188 }, { flag: "velocity", count: 301 }, { flag: "new_device", count: 96 }],
    series,
  };
}

// ---------- alerts + models state ----------
const channels = [
  { id: "ch-1", type: "webhook", name: "Ops webhook", enabled: true, url: "https://hooks.example.com/antibot", chatId: null, secretSet: true, createdAt: "2026-11-10T09:00:00Z" },
  { id: "ch-2", type: "telegram", name: "On-call Telegram", enabled: true, url: null, chatId: "-1001234567890", secretSet: true, createdAt: "2026-11-12T09:00:00Z" },
];
const mkRule = (id, name, type, threshold, windowSeconds, cooldownSeconds, channelIds, extra = {}) => ({ id, name, type, threshold, windowSeconds, cooldownSeconds, enabled: true, channelIds, linkId: null, lastFiredAt: null, createdAt: "2026-11-10T10:00:00Z", updatedAt: "2026-11-10T10:00:00Z", ...extra });
let rules = [
  mkRule("ar-1", "Bot spike on campaigns", "bot_rate_spike", { minFinals: 50, rate: 0.4 }, 900, 3600, ["ch-1", "ch-2"], { lastFiredAt: "2026-11-27T08:15:00Z" }),
  mkRule("ar-2", "Honeypot activity", "honeypot_hits", { count: 10 }, 3600, 21600, ["ch-1"]),
  mkRule("ar-3", "Canary clicked", "canary_hits", { count: 1 }, 300, 900, ["ch-2"], { enabled: false }),
];
let events = [
  { id: "ae-1", ruleId: "ar-1", ruleType: "bot_rate_spike", ts: "2026-11-27T08:15:00Z", summary: "Bot rate 46% (212 of 461 final verdicts) in the last 15 minutes", payload: { rate: 0.46, finals: 461 }, deliveries: [{ channelId: "ch-1", status: "delivered", attempts: 1, httpStatus: 200, error: null, ts: "2026-11-27T08:15:01Z" }, { channelId: "ch-2", status: "failed", attempts: 3, httpStatus: 401, error: "http_401", ts: "2026-11-27T08:15:09Z" }] },
  { id: "ae-2", ruleId: "ar-2", ruleType: "honeypot_hits", ts: "2026-11-26T22:40:00Z", summary: "14 honeypot hits in the last hour", payload: { count: 14 }, deliveries: [{ channelId: "ch-1", status: "delivered", attempts: 2, httpStatus: 200, error: null, ts: "2026-11-26T22:40:03Z" }] },
  { id: "ae-3", ruleId: "ar-3", ruleType: "canary_hits", ts: "2026-11-24T13:05:00Z", summary: "1 canary hit on link launch-event", payload: { count: 1, linkId: "launch-event" }, deliveries: [] },
];
const models = [
  { version: "20261125-1030-9d41c0e", sha256: "9d41c0e".padEnd(64, "a"), file: "model.json", createdAt: "2026-11-25T10:30:00Z", active: true, mode: "shadow", activeOrgs: [], deployable: true, synthetic: false, metrics: { auc: 0.9812, prAuc: 0.9654, test: { humans: 412, bots: 1180, humanFpAtBalanced: 0.0073, botRecall: 0.94 }, trees: 180 }, thresholds: { challenge: 45, bot: 80 } },
  { version: "20261118-0800-b2c7a11", sha256: "b2c7a11".padEnd(64, "b"), file: "model.json", createdAt: "2026-11-18T08:00:00Z", active: false, mode: null, activeOrgs: [], deployable: false, synthetic: true, metrics: { auc: 0.9411, prAuc: 0.9102, test: { humans: 31, bots: 220, humanFpAtBalanced: 0.032, botRecall: 0.88 }, trees: 120 }, thresholds: { challenge: 45, bot: 80 } },
];


/** Handles the M3 routes; returns true when the request was answered. */
export async function m3Routes(ctx) {
  const { path, m, q, req, res, user, json, err, readBody, paginate, links, forbid, isAdminRole } = ctx;
  let mm;

  if (path === "/analytics/conversions" && m === "GET") {
    json(res, 200, conversionStats(q, links));
    return true;
  }
  if (path === "/analytics/login-risk" && m === "GET") {
    json(res, 200, loginRiskStats());
    return true;
  }

  // alerts: reads any role, writes admin+
  if (path === "/alerts/rules" && m === "GET") { json(res, 200, paginate(rules, q)); return true; }
  if (path === "/alerts/channels" && m === "GET") { json(res, 200, paginate(channels, q)); return true; }
  if (path === "/alerts/events" && m === "GET") {
    const ruleId = q.get("ruleId");
    json(res, 200, paginate(events.filter((e) => !ruleId || e.ruleId === ruleId), q));
    return true;
  }
  if (path.startsWith("/alerts/") && m !== "GET" && !isAdminRole(user)) { forbid(); return true; }

  if (path === "/alerts/rules" && m === "POST") {
    const b = await readBody(req);
    if (!b?.name || !b?.type || typeof b.threshold !== "object") { err(res, 400, "bad_request", "name, type and threshold are required"); return true; }
    const r = mkRule("ar-" + randomUUID().slice(0, 6), b.name, b.type, b.threshold, b.windowSeconds ?? 900, b.cooldownSeconds ?? 3600, b.channelIds ?? [], { enabled: b.enabled ?? true, linkId: b.linkId ?? null, createdAt: new Date().toISOString(), updatedAt: new Date().toISOString() });
    rules.unshift(r);
    json(res, 201, r);
    return true;
  }
  if ((mm = path.match(/^\/alerts\/rules\/([^/]+)$/))) {
    const r = rules.find((x) => x.id === mm[1]);
    if (!r) { err(res, 404, "not_found", "Rule not found"); return true; }
    if (m === "PATCH") { Object.assign(r, (await readBody(req)) ?? {}, { updatedAt: new Date().toISOString() }); json(res, 200, r); return true; }
    if (m === "DELETE") { rules = rules.filter((x) => x !== r); res.writeHead(204); res.end(); return true; }
  }
  if (path === "/alerts/channels" && m === "POST") {
    const b = await readBody(req);
    if (!b?.name || !["webhook", "telegram"].includes(b.type)) { err(res, 400, "bad_request", "name and type are required"); return true; }
    if (b.type === "webhook") {
      let u;
      try { u = new URL(b.url); } catch { err(res, 422, "invalid_webhook_url", "The webhook URL is not valid", { reason: "invalid_url" }); return true; }
      if (u.protocol !== "https:" && u.hostname !== "localhost") { err(res, 422, "invalid_webhook_url", "Webhook URLs must use HTTPS", { reason: "https_required" }); return true; }
      if (/^(10\.|192\.168\.|127\.)/.test(u.hostname)) { err(res, 422, "invalid_webhook_url", "This address is not allowed", { reason: "blocked_address" }); return true; }
    } else if (!b.botToken || !b.chatId) { err(res, 400, "bad_request", "botToken and chatId are required for telegram"); return true; }
    const c = { id: "ch-" + randomUUID().slice(0, 6), type: b.type, name: b.name, enabled: b.enabled ?? true, url: b.type === "webhook" ? b.url : null, chatId: b.type === "telegram" ? b.chatId : null, secretSet: true, createdAt: new Date().toISOString() };
    channels.push(c);
    json(res, 201, b.type === "webhook" && !b.secret ? { ...c, secret: "whsec_" + randomUUID().replaceAll("-", "") } : c);
    return true;
  }
  if ((mm = path.match(/^\/alerts\/channels\/([^/]+)(\/test)?$/))) {
    const c = channels.find((x) => x.id === mm[1]);
    if (!c) { err(res, 404, "not_found", "Channel not found"); return true; }
    if (mm[2] && m === "POST") {
      const ok = c.type === "webhook";
      const d = ok ? { channelId: c.id, status: "delivered", attempts: 1, httpStatus: 200, error: null, ts: new Date().toISOString() } : { channelId: c.id, status: "failed", attempts: 3, httpStatus: 401, error: "http_401", ts: new Date().toISOString() };
      events.unshift({ id: "ae-" + randomUUID().slice(0, 6), ruleId: "test", ruleType: "bot_rate_spike", ts: d.ts, summary: `Test notification to ${c.name}`, payload: { test: true }, deliveries: [d] });
      json(res, 200, d);
      return true;
    }
    if (m === "PATCH") { Object.assign(c, (await readBody(req)) ?? {}); delete c.secret; delete c.botToken; json(res, 200, c); return true; }
    if (m === "DELETE") { channels.splice(channels.indexOf(c), 1); for (const r of rules) r.channelIds = r.channelIds.filter((x) => x !== c.id); res.writeHead(204); res.end(); return true; }
  }

  // models: platform admins only
  if (path.startsWith("/models")) {
    if (user.platformRole !== "admin") { forbid(); return true; }
    if (path === "/models" && m === "GET") { json(res, 200, models); return true; }
    if ((mm = path.match(/^\/models\/([^/]+)\/activate$/)) && m === "POST") {
      const model = models.find((x) => x.version === mm[1]);
      if (!model) { err(res, 404, "not_found", "Model not found"); return true; }
      const b = await readBody(req);
      if (!["shadow", "active"].includes(b?.mode)) { err(res, 400, "bad_request", "mode must be shadow or active"); return true; }
      if (b.mode === "active" && model.deployable === false) { err(res, 422, "model_not_deployable", "This model is not deployable"); return true; }
      for (const x of models) { x.active = false; x.mode = null; x.activeOrgs = []; }
      Object.assign(model, { active: true, mode: b.mode, activeOrgs: b.mode === "active" ? (b.activeOrgs ?? []) : [] });
      json(res, 200, model);
      return true;
    }
    if ((mm = path.match(/^\/models\/([^/]+)\/shadow-metrics$/)) && m === "GET") {
      const model = models.find((x) => x.version === mm[1]);
      if (!model) { err(res, 404, "not_found", "Model not found"); return true; }
      json(res, 200, { version: model.version, events: model.active ? 48210 : 0, agreementRate: 0.962, meanAbsLogOdds: 0.41, flipsToBot: 312, flipsToHuman: 1388, humans: 31200, bots: 9800, labelled: { events: 640, ruleAccuracy: 0.931, modelAccuracy: 0.957 }, agreementWithFinal: { model: 0.973, rule: 0.951 }, byMode: { balanced: { thresholds: { challenge: 45, bot: 80 }, humanFpRate: { model: 0.0061, rule: 0.0094 }, botRecall: { model: 0.953, rule: 0.912 }, botLevelRecall: { model: 0.81, rule: 0.77 } } } });
      return true;
    }
  }
  return false;
}
