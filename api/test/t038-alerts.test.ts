/**
 * T-038 alerts (architecture 16.6): rule evaluation on seeded ClickHouse data (exact firing, just-below controls, window exactness, link and org scoping),
 * cooldown and the atomic claim, deliveries to a fake webhook receiver (signature, retries) and a fake Telegram Bot API, encrypted channel secrets,
 * SSRF at create and at delivery, RBAC/scope matrix for every route, privacy of payloads and logs. ClickHouse database ab_t038_a*; no network.
 */
import { createClient, type ClickHouseClient } from "@clickhouse/client";
import { createHmac, randomBytes, randomUUID } from "node:crypto";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { eq } from "drizzle-orm";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { eventToRow, toClickHouseTs3, type ParsedEvent } from "../src/clickhouse/event.js";
import { runMigrations } from "../src/clickhouse/migrate.js";
import { generateEvent, makeRng } from "../src/clickhouse/synthetic.js";
import { alertChannels, alertDeliveries, alertEvents, alertRules } from "../src/db/schema.js";
import { decryptSecret } from "../src/lib/crypto.js";
import { acquireAlertLock, channelKey, runAlertsOnce, startAlertWorker, type WorkerDeps } from "../src/modules/alerts/service.js";
import { call, cookieOf, register, setRole, uniq, type Session } from "./helpers.js";
import { rip } from "./keys-helpers.js";
import { checkResponse } from "./openapi.js";
import { makeEnvWithServices, type Env2 } from "./t038-helpers.js";

const DB = `ab_t038_a${randomBytes(4).toString("hex")}`;
const chUp = await (async () => {
  try {
    const c = createClient({ url: "http://localhost:8123", username: "antibot", password: "antibot", request_timeout: 2000 });
    const ok = (await c.ping()).success;
    await c.close();
    return ok;
  } catch {
    return false;
  }
})();

// ---- fake receivers ------------------------------------------------------------------------------------------------
interface Hit {
  path: string;
  headers: Record<string, string | string[] | undefined>;
  body: string;
}
const hits: Hit[] = [];
let respond: (path: string, n: number) => number = () => 200;
const counts = new Map<string, number>();
let receiver: Server;
let rbase = "";
let tgBase = "";
let tg: Server;
const tgHits: Hit[] = [];

const SECRET = "whsec_alerts_test_secret_0123456789";
const TG_TOKEN = "123456:ABCdef_ghiJKL-mnopQRS";

async function serve(on: (h: Hit) => number): Promise<{ s: Server; base: string }> {
  const s = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const status = on({ path: req.url ?? "", headers: req.headers, body: Buffer.concat(chunks).toString("utf8") });
      res.statusCode = status;
      res.end("{}");
    });
  });
  await new Promise<void>((r) => s.listen(0, "127.0.0.1", r));
  return { s, base: `http://127.0.0.1:${(s.address() as AddressInfo).port}` };
}

// ---- ClickHouse fixtures -------------------------------------------------------------------------------------------
const NOW = new Date(Math.floor(Date.now() / 1000) * 1000);
const rng = makeRng(38);
interface EvOpts {
  ago: number; // seconds before NOW
  link?: string;
  kind: "bot" | "human" | "click" | "honeypot" | "canary" | "chfail" | "chpass" | "verified";
  asn?: number;
  request?: string;
}
function ev(org: string, o: EvOpts): ParsedEvent {
  const link = o.link ?? "L1";
  const e = generateEvent(rng, { orgId: org, linkIds: [link] }, NOW.getTime() - o.ago * 1000);
  const base = {
    ...e, org_id: org, link_id: link, request_id: o.request ?? randomUUID(), event_type: "decision" as ParsedEvent["event_type"],
    phase: "request" as ParsedEvent["phase"], action: "ALLOW" as ParsedEvent["action"], outcome: "destination" as ParsedEvent["outcome"],
    is_human: false, verified_agent: false, whitelisted: false, category: "", asn: o.asn ?? 64496, signals: [] as ParsedEvent["signals"],
  };
  switch (o.kind) {
    case "bot": return { ...base, action: "BLOCK", outcome: "block", category: "datacenter" };
    case "human": return { ...base, is_human: true };
    case "click": return base;
    case "honeypot": return { ...base, event_type: "honeypot", action: "NONE" };
    case "canary":
      return { ...base, action: "BLOCK", outcome: "decoy", category: "headless", signals: [{ id: "l8.canary.hit", layer: 8, score: 1, conf: 1, weight: 10, points: 10 }] };
    case "chfail": return { ...base, event_type: "challenge_fail", phase: "challenge", action: "DECEIVE", outcome: "decoy", category: "automation" };
    case "chpass": return { ...base, event_type: "challenge_pass", phase: "challenge", is_human: true };
    case "verified": return { ...base, verified_agent: true, category: "verified_agent" };
  }
}
const many = (org: string, n: number, o: EvOpts): ParsedEvent[] => Array.from({ length: n }, (_, i) => ev(org, { ...o, ago: o.ago + (i % 5) }));

interface LoginRow {
  event_id: string; ts: string; org_id: string; request_id: string; user_hash: string; ip_hash: string; device_id: string; ua_hash: string;
  outcome: string; pw_fp_hash: string; risk: number; flags: string[]; action: string;
}
const loginRow = (org: string, ago: number, flags: string[], user: string): LoginRow => ({
  event_id: randomUUID(), ts: toClickHouseTs3(new Date(NOW.getTime() - ago * 1000).toISOString()), org_id: org, request_id: randomUUID(), user_hash: user,
  ip_hash: "h".repeat(32), device_id: "", ua_hash: "", outcome: "failure", pw_fp_hash: "", risk: 50, flags, action: "challenge",
});
const convRow = (org: string, request: string, ago: number, id: string, value = 10) => ({
  event_id: randomUUID(), ts: toClickHouseTs3(new Date(NOW.getTime() - ago * 1000).toISOString()), org_id: org, link_id: "L1", request_id: request,
  conversion_id: id, value, currency: "EUR", source: "postback",
});

interface Case {
  name: string;
  fires: boolean;
  seed: (org: string) => { events?: ParsedEvent[]; logins?: LoginRow[]; conversions?: ReturnType<typeof convRow>[] };
  /** Expected payload fields of a firing (subset). */
  payload?: Record<string, unknown>;
  linkId?: string;
}
interface Scenario {
  type: string;
  threshold: Record<string, number>;
  windowSeconds: number;
  cases: Case[];
}

const W15 = 900;
const scenarios: Scenario[] = [
  {
    type: "bot_rate_spike", threshold: { minFinals: 10, rate: 0.5 }, windowSeconds: W15,
    cases: [
      { name: "6 bots of 10 verdicts (60 %) fires; noise outside the window and other orgs is ignored", fires: true, payload: { bots: 6, finals: 10, botRate: 0.6 },
        seed: (o) => ({ events: [...many(o, 6, { ago: 120, kind: "bot" }), ...many(o, 4, { ago: 120, kind: "human" }), ...many(o, 30, { ago: 1200, kind: "human" }), ...many(randomUUID(), 50, { ago: 60, kind: "bot" })] }) },
      { name: "exactly 5 of 10 (50 %) fires (>= threshold)", fires: true, payload: { bots: 5, finals: 10, botRate: 0.5 },
        seed: (o) => ({ events: [...many(o, 5, { ago: 60, kind: "bot" }), ...many(o, 5, { ago: 60, kind: "human" })] }) },
      { name: "9 verdicts, all bots: below minFinals", fires: false, seed: (o) => ({ events: many(o, 9, { ago: 60, kind: "bot" }) }) },
      { name: "4 of 10 (40 %): below the rate; 50 old bots outside the window do not count", fires: false,
        seed: (o) => ({ events: [...many(o, 4, { ago: 60, kind: "bot" }), ...many(o, 6, { ago: 60, kind: "human" }), ...many(o, 50, { ago: 1200, kind: "bot" })] }) },
    ],
  },
  {
    type: "traffic_spike", threshold: { minClicks: 20, factor: 3, baselineWindows: 2 }, windowSeconds: 600,
    cases: [
      { name: "30 clicks vs baseline mean 10 (3.0x) fires", fires: true, payload: { clicks: 30, baselineMean: 10 },
        seed: (o) => ({ events: [...many(o, 30, { ago: 100, kind: "click" }), ...many(o, 12, { ago: 800, kind: "click" }), ...many(o, 8, { ago: 1100, kind: "click" })] }) },
      { name: "29 clicks vs mean 10: below 3x", fires: false,
        seed: (o) => ({ events: [...many(o, 29, { ago: 100, kind: "click" }), ...many(o, 12, { ago: 800, kind: "click" }), ...many(o, 8, { ago: 1100, kind: "click" })] }) },
      { name: "30 clicks vs mean 20: below 3x", fires: false,
        seed: (o) => ({ events: [...many(o, 30, { ago: 100, kind: "click" }), ...many(o, 20, { ago: 800, kind: "click" }), ...many(o, 20, { ago: 1100, kind: "click" })] }) },
      { name: "no baseline at all: 20 clicks (minClicks) fires", fires: true, payload: { clicks: 20, baselineMean: 0 },
        seed: (o) => ({ events: many(o, 20, { ago: 100, kind: "click" }) }) },
    ],
  },
  {
    type: "new_asn_flood", threshold: { minClicks: 10, lookbackDays: 7 }, windowSeconds: W15,
    cases: [
      { name: "AS64500 (new) has 10 clicks; AS64501 has 12 but was seen 2 days ago", fires: true, payload: { asns: [{ asn: 64500, clicks: 10 }] },
        seed: (o) => ({ events: [...many(o, 10, { ago: 100, kind: "click", asn: 64500 }), ...many(o, 12, { ago: 100, kind: "click", asn: 64501 }), ev(o, { ago: 2 * 86400, kind: "click", asn: 64501 })] }) },
      { name: "a new ASN with 9 clicks stays below minClicks", fires: false, seed: (o) => ({ events: many(o, 9, { ago: 100, kind: "click", asn: 64502 }) }) },
      { name: "a click 8 days ago is outside the 7-day lookback", fires: true, payload: { asns: [{ asn: 64503, clicks: 10 }] },
        seed: (o) => ({ events: [...many(o, 10, { ago: 100, kind: "click", asn: 64503 }), ev(o, { ago: 8 * 86400, kind: "click", asn: 64503 })] }) },
    ],
  },
  {
    type: "honeypot_hits", threshold: { count: 5 }, windowSeconds: W15,
    cases: [
      { name: "5 hits fire; 3 more hits outside the window are not counted", fires: true, payload: { hits: 5 },
        seed: (o) => ({ events: [...many(o, 5, { ago: 60, kind: "honeypot" }), ...many(o, 3, { ago: 1500, kind: "honeypot" })] }) },
      { name: "4 hits do not", fires: false, seed: (o) => ({ events: many(o, 4, { ago: 60, kind: "honeypot" }) }) },
      { name: "link scope: 3 hits on L1 + 3 on L2, the rule for L1 stays quiet", fires: false, linkId: "L1",
        seed: (o) => ({ events: [...many(o, 3, { ago: 60, kind: "honeypot", link: "L1" }), ...many(o, 3, { ago: 60, kind: "honeypot", link: "L2" })] }) },
      { name: "link scope: 5 hits on L2 fire the rule for L2 (payload carries the link id)", fires: true, linkId: "L2", payload: { hits: 5, linkId: "L2" },
        seed: (o) => ({ events: [...many(o, 5, { ago: 60, kind: "honeypot", link: "L2" }), ...many(o, 9, { ago: 60, kind: "honeypot", link: "L1" })] }) },
    ],
  },
  {
    type: "canary_hits", threshold: { count: 2 }, windowSeconds: W15,
    cases: [
      { name: "2 canary hits fire", fires: true, payload: { hits: 2 }, seed: (o) => ({ events: many(o, 2, { ago: 60, kind: "canary" }) }) },
      { name: "1 canary hit does not", fires: false, seed: (o) => ({ events: many(o, 1, { ago: 60, kind: "canary" }) }) },
    ],
  },
  {
    type: "challenge_fail_spike", threshold: { count: 5, rate: 0.5 }, windowSeconds: W15,
    cases: [
      { name: "5 failures vs 5 passes (50 %) fires", fires: true, payload: { failed: 5, passed: 5, failRate: 0.5 },
        seed: (o) => ({ events: [...many(o, 5, { ago: 60, kind: "chfail" }), ...many(o, 5, { ago: 60, kind: "chpass" })] }) },
      { name: "5 failures vs 6 passes (45 %): below the rate", fires: false,
        seed: (o) => ({ events: [...many(o, 5, { ago: 60, kind: "chfail" }), ...many(o, 6, { ago: 60, kind: "chpass" })] }) },
      { name: "4 failures, no passes: below the count", fires: false, seed: (o) => ({ events: many(o, 4, { ago: 60, kind: "chfail" }) }) },
    ],
  },
  {
    type: "credential_stuffing", threshold: { count: 3 }, windowSeconds: W15,
    cases: [
      { name: "2 stuffing + 1 spray events fire; an old one and an unflagged one are not counted", fires: true, payload: { flagged: 3, stuffing: 2, spray: 1, distinctUsers: 3 },
        seed: (o) => ({ logins: [loginRow(o, 60, ["stuffing"], "u1"), loginRow(o, 70, ["stuffing", "velocity"], "u2"), loginRow(o, 80, ["spray"], "u3"), loginRow(o, 1500, ["spray"], "u4"), loginRow(o, 60, ["velocity"], "u5")] }) },
      { name: "2 flagged events stay below", fires: false, seed: (o) => ({ logins: [loginRow(o, 60, ["stuffing"], "u1"), loginRow(o, 70, ["spray"], "u2")] }) },
    ],
  },
  {
    type: "verified_agent_drop", threshold: { minBaseline: 10, dropRatio: 0.5, baselineWindows: 2 }, windowSeconds: W15,
    cases: [
      { name: "6 now vs baseline mean 12 (<= 50 %) fires", fires: true, payload: { verifiedAgents: 6, baselineMean: 12 },
        seed: (o) => ({ events: [...many(o, 6, { ago: 60, kind: "verified" }), ...many(o, 14, { ago: 1100, kind: "verified" }), ...many(o, 10, { ago: 1900, kind: "verified" })] }) },
      { name: "7 now vs mean 12: not low enough", fires: false,
        seed: (o) => ({ events: [...many(o, 7, { ago: 60, kind: "verified" }), ...many(o, 14, { ago: 1100, kind: "verified" }), ...many(o, 10, { ago: 1900, kind: "verified" })] }) },
      { name: "baseline mean 8 is below minBaseline: never fires", fires: false,
        seed: (o) => ({ events: [...many(o, 0, { ago: 60, kind: "verified" }), ...many(o, 8, { ago: 1100, kind: "verified" }), ...many(o, 8, { ago: 1900, kind: "verified" })] }) },
    ],
  },
  {
    type: "bot_conversions", threshold: { count: 2 }, windowSeconds: W15,
    cases: [
      { name: "2 conversions of bot-verdict clicks fire", fires: true, payload: { conversions: 2, value: 30, links: ["L1"] },
        seed: (o) => {
          const r1 = `${o}-b1`;
          const r2 = `${o}-b2`;
          return {
            events: [ev(o, { ago: 3000, kind: "bot", request: r1 }), ev(o, { ago: 2000, kind: "bot", request: r2 })],
            conversions: [convRow(o, r1, 120, "c1", 10), convRow(o, r2, 60, "c2", 20)],
          };
        } },
      { name: "1 bot conversion + 1 human conversion stays below", fires: false,
        seed: (o) => {
          const r1 = `${o}-b1`;
          const r2 = `${o}-h1`;
          return { events: [ev(o, { ago: 3000, kind: "bot", request: r1 }), ev(o, { ago: 2000, kind: "human", request: r2 })], conversions: [convRow(o, r1, 120, "c1"), convRow(o, r2, 60, "c2")] };
        } },
      { name: "bot conversions older than the window do not count", fires: false,
        seed: (o) => {
          const r1 = `${o}-b1`;
          const r2 = `${o}-b2`;
          return { events: [ev(o, { ago: 90000, kind: "bot", request: r1 }), ev(o, { ago: 90000, kind: "bot", request: r2 })], conversions: [convRow(o, r1, 3600, "c1"), convRow(o, r2, 3000, "c2")] };
        } },
    ],
  },
];

// ---- setup -----------------------------------------------------------------------------------------------------------------
let ch: ClickHouseClient;
let t: Env2;
let deps: WorkerDeps;
interface Placed {
  scenario: Scenario;
  c: Case;
  org: Session;
  ruleId: string;
  channelId: string;
}
const placed: Placed[] = [];
let firstRun: Awaited<ReturnType<typeof runAlertsOnce>>;

const devEnv = () => ({
  AB_ENV: "dev", AB_CLICKHOUSE_DB: DB, AB_TELEGRAM_API_BASE: tgBase, AB_ALERTS_RETRY_BASE_MS: "1", AB_ALERTS_TIMEOUT_MS: "1500", AB_API_KEY_RATE_LIMIT: "5000",
});

beforeAll(async () => {
  ch = createClient({ url: "http://localhost:8123", username: "antibot", password: "antibot" });
  const r = await serve((h) => {
    hits.push(h);
    const n = (counts.get(h.path) ?? 0) + 1;
    counts.set(h.path, n);
    return respond(h.path, n);
  });
  receiver = r.s;
  rbase = r.base;
  const g = await serve((h) => {
    tgHits.push(h);
    return 200;
  });
  tg = g.s;
  tgBase = g.base;
  t = await makeEnvWithServices(devEnv(), ch);
  deps = { config: t.app.config, ctx: t.app.ctx, ch, log: { warn: (o, m) => void t.logs.push(JSON.stringify({ o, m })) } };
  if (!chUp) return;
  await ch.command({ query: `DROP DATABASE IF EXISTS ${DB}` });
  await runMigrations(ch, DB);

  const events: ParsedEvent[] = [];
  const logins: LoginRow[] = [];
  const conversions: ReturnType<typeof convRow>[] = [];
  for (const sc of scenarios) {
    for (const c of sc.cases) {
      const org = await register(t.app, "al");
      const ch1 = await call(t.app, "POST", "/v1/alerts/channels", { cookie: org.cookie, ip: rip(), body: { type: "webhook", name: "hook", url: `${rbase}/org/${org.orgId}`, secret: SECRET } });
      expect(ch1.statusCode, ch1.body).toBe(201);
      const rule = await createRuleFor(org, sc, ch1.json().id, c.linkId ?? null);
      const s = c.seed(org.orgId);
      events.push(...(s.events ?? []));
      logins.push(...(s.logins ?? []));
      conversions.push(...(s.conversions ?? []));
      placed.push({ scenario: sc, c, org, ruleId: rule, channelId: ch1.json().id });
    }
  }
  if (events.length) await ch.insert({ table: `${DB}.decision_events`, values: events.map(eventToRow), format: "JSONEachRow" });
  if (logins.length) await ch.insert({ table: `${DB}.login_risk_events`, values: logins, format: "JSONEachRow" });
  if (conversions.length) await ch.insert({ table: `${DB}.conversions`, values: conversions, format: "JSONEachRow" });
  firstRun = await runAlertsOnce(deps, NOW);
}, 180_000);

/** Create a rule through the API. Link-scoped rules use the literal ClickHouse link names (L1/L2) of the fixtures, set directly in the row. */
async function createRuleFor(org: Session, sc: Scenario, channelId: string, linkId: string | null): Promise<string> {
  const r = await call(t.app, "POST", "/v1/alerts/rules", {
    cookie: org.cookie, ip: rip(),
    body: { name: `${sc.type} rule`, type: sc.type, threshold: sc.threshold, windowSeconds: sc.windowSeconds, cooldownSeconds: 3600, channelIds: [channelId] },
  });
  expect(r.statusCode, r.body).toBe(201);
  const id = r.json().id as string;
  if (linkId) await t.db.update(alertRules).set({ linkId }).where(eq(alertRules.id, id));
  return id;
}

afterAll(async () => {
  await t?.close();
  receiver?.close();
  tg?.close();
  if (chUp) await ch.command({ query: `DROP DATABASE IF EXISTS ${DB}` }).catch(() => undefined);
  await ch.close();
});

const ipRe = /\b\d{1,3}(\.\d{1,3}){3}\b/;
const verifySig = (h: Hit): boolean => {
  const m = /^t=(\d+),v1=([0-9a-f]{64})$/.exec(String(h.headers["x-antibot-signature"]));
  if (!m) return false;
  return createHmac("sha256", SECRET).update(`${m[1]}.${h.body}`).digest("hex") === m[2];
};

describe.skipIf(!chUp)("rule evaluation on seeded ClickHouse data", () => {
  it("the first pass evaluated every rule without errors", () => {
    expect(firstRun.errors).toBe(0);
    expect(firstRun.evaluated).toBe(placed.length);
    expect(firstRun.fired).toBe(placed.filter((p) => p.c.fires).length);
    expect(firstRun.skippedCooldown).toBe(0);
  });

  for (const sc of scenarios) {
    for (const c of sc.cases) {
      it(`${sc.type}: ${c.name}`, async () => {
        const p = placed.find((x) => x.c === c)!;
        const evs = await t.db.select().from(alertEvents).where(eq(alertEvents.ruleId, p.ruleId));
        const mine = hits.filter((h) => h.path === `/org/${p.org.orgId}`);
        const [rule] = await t.db.select().from(alertRules).where(eq(alertRules.id, p.ruleId));
        if (!c.fires) {
          expect(evs).toHaveLength(0);
          expect(mine).toHaveLength(0);
          expect(rule?.lastFiredAt).toBeNull();
          return;
        }
        expect(evs).toHaveLength(1);
        const e = evs[0]!;
        expect(e.ruleType).toBe(sc.type);
        expect(e.orgId).toBe(p.org.orgId);
        expect(e.payload).toMatchObject(c.payload ?? {});
        expect(e.summary.length).toBeGreaterThan(10);
        expect(rule?.lastFiredAt?.getTime()).toBe(NOW.getTime());
        // exactly one signed webhook delivery, with the same content
        expect(mine).toHaveLength(1);
        const hit = mine[0]!;
        expect(verifySig(hit)).toBe(true);
        const body = JSON.parse(hit.body) as { id: string; type: string; rule: { id: string; type: string }; summary: string; data: Record<string, unknown> };
        expect(body).toMatchObject({ id: e.id, type: "alert.fired", rule: { id: p.ruleId, type: sc.type }, summary: e.summary });
        expect(body.data).toMatchObject(c.payload ?? {});
        const [d] = await t.db.select().from(alertDeliveries).where(eq(alertDeliveries.eventId, e.id));
        expect(d).toMatchObject({ channelId: p.channelId, status: "delivered", attempts: 1, httpStatus: 200, error: null });
        // privacy: no IPs, user agents or e-mail addresses in what leaves the system
        for (const text of [e.summary, JSON.stringify(e.payload), hit.body]) {
          expect(text).not.toMatch(ipRe);
          expect(text).not.toMatch(/Mozilla|Chrome\/|@/);
        }
      });
    }
  }
});

describe.skipIf(!chUp)("cooldown, atomic claim, worker lock", () => {
  async function fresh(cooldown = 60) {
    const org = await register(t.app, "cd");
    const c = await call(t.app, "POST", "/v1/alerts/channels", { cookie: org.cookie, ip: rip(), body: { type: "webhook", name: "h", url: `${rbase}/cd/${org.orgId}`, secret: SECRET } });
    const r = await call(t.app, "POST", "/v1/alerts/rules", {
      cookie: org.cookie, ip: rip(), body: { name: "cd", type: "honeypot_hits", threshold: { count: 3 }, windowSeconds: 900, cooldownSeconds: cooldown, channelIds: [c.json().id] },
    });
    await ch.insert({ table: `${DB}.decision_events`, values: many(org.orgId, 4, { ago: 30, kind: "honeypot" }).map(eventToRow), format: "JSONEachRow" });
    return { org, ruleId: r.json().id as string, path: `/cd/${org.orgId}` };
  }
  const only = (ruleId: string) => t.db.select().from(alertEvents).where(eq(alertEvents.ruleId, ruleId));

  it("fires once, stays quiet during the cooldown even though the condition holds, fires again after it", async () => {
    const { ruleId, path } = await fresh(60);
    const at = (s: number) => new Date(NOW.getTime() + s * 1000);
    const r1 = await runAlertsOnce(deps, at(0));
    expect(r1.fired).toBeGreaterThanOrEqual(1);
    expect(await only(ruleId)).toHaveLength(1);
    const during = await runAlertsOnce(deps, at(59));
    expect(await only(ruleId)).toHaveLength(1);
    expect(during.skippedCooldown).toBeGreaterThanOrEqual(1);
    await runAlertsOnce(deps, at(61));
    expect(await only(ruleId)).toHaveLength(2);
    expect(hits.filter((h) => h.path === path)).toHaveLength(2);
  });

  it("two concurrent runners can never fire the same rule twice (atomic claim)", async () => {
    const { ruleId, path } = await fresh(3600);
    await Promise.all([runAlertsOnce(deps, NOW), runAlertsOnce(deps, NOW), runAlertsOnce(deps, NOW)]);
    expect(await only(ruleId)).toHaveLength(1);
    expect(hits.filter((h) => h.path === path)).toHaveLength(1);
  });

  it("a disabled rule is not evaluated; re-enabling it makes it fire", async () => {
    const { org, ruleId } = await fresh(3600);
    const off = await call(t.app, "PATCH", `/v1/alerts/rules/${ruleId}`, { cookie: org.cookie, ip: rip(), body: { enabled: false } });
    expect(off.statusCode).toBe(200);
    await runAlertsOnce(deps, NOW);
    expect(await only(ruleId)).toHaveLength(0);
    await call(t.app, "PATCH", `/v1/alerts/rules/${ruleId}`, { cookie: org.cookie, ip: rip(), body: { enabled: true } });
    await runAlertsOnce(deps, NOW);
    expect(await only(ruleId)).toHaveLength(1);
  });

  it("the Redis lock admits one runner per interval across replicas", async () => {
    const key = "ab:alerts:lock";
    await t.redis.del(key);
    expect(await acquireAlertLock(t.redis, "replica-a", 60_000)).toBe(true);
    expect(await acquireAlertLock(t.redis, "replica-b", 60_000)).toBe(false);
    const ttl = await t.redis.pttl(key);
    expect(ttl).toBeGreaterThan(0);
    expect(ttl).toBeLessThanOrEqual(48_000);
    await t.redis.del(key);
    // the worker only evaluates when it holds the lock
    let passes = 0;
    const cfg = { ...deps.config, AB_ALERTS_INTERVAL_MS: 120 };
    const stopA = startAlertWorker({ ...deps, config: cfg, prepare: async () => void passes++ });
    const stopB = startAlertWorker({ ...deps, config: cfg, prepare: async () => void passes++ });
    await new Promise((r) => setTimeout(r, 450));
    stopA();
    stopB();
    // 450 ms / 120 ms interval, lock held ~96 ms: at most one pass per tick across both workers
    expect(passes).toBeGreaterThanOrEqual(1);
    expect(passes).toBeLessThanOrEqual(4);
    await t.redis.del(key);
  });
});

describe.skipIf(!chUp)("Telegram delivery (fake Bot API) and secrets at rest", () => {
  it("creates a Telegram channel, never returns or logs the token, stores it encrypted, and sends sendMessage on fire", async () => {
    const org = await register(t.app, "tg");
    t.logs.length = 0;
    const c = await call(t.app, "POST", "/v1/alerts/channels", { cookie: org.cookie, ip: rip(), body: { type: "telegram", name: "ops", botToken: TG_TOKEN, chatId: "-1001234567890" } });
    expect(c.statusCode, c.body).toBe(201);
    checkResponse("/alerts/channels", "post", c);
    expect(c.json()).toMatchObject({ type: "telegram", chatId: "-1001234567890", secretSet: true, url: null });
    expect(c.body).not.toContain(TG_TOKEN);
    const [row] = await t.db.select().from(alertChannels).where(eq(alertChannels.id, c.json().id));
    expect(row?.secretEnc).toMatch(/^v1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
    expect(row?.secretEnc).not.toContain(TG_TOKEN);
    expect(decryptSecret(channelKey(t.app.config), row!.secretEnc!)).toBe(TG_TOKEN);
    const list = await call(t.app, "GET", "/v1/alerts/channels", { cookie: org.cookie });
    expect(list.body).not.toContain(TG_TOKEN);
    const r = await call(t.app, "POST", "/v1/alerts/rules", {
      cookie: org.cookie, ip: rip(), body: { name: "tg", type: "honeypot_hits", threshold: { count: 2 }, windowSeconds: 900, channelIds: [c.json().id] },
    });
    await ch.insert({ table: `${DB}.decision_events`, values: many(org.orgId, 2, { ago: 30, kind: "honeypot" }).map(eventToRow), format: "JSONEachRow" });
    tgHits.length = 0;
    await runAlertsOnce(deps, NOW);
    const mine = tgHits.filter((h) => h.path === `/bot${TG_TOKEN}/sendMessage`);
    expect(mine).toHaveLength(1);
    const msg = JSON.parse(mine[0]!.body) as { chat_id: string; text: string };
    expect(msg.chat_id).toBe("-1001234567890");
    expect(msg.text).toMatch(/^\[AntiBot\] tg: Honeypot hits: 2 in the last 15 min/);
    expect(msg.text).not.toMatch(ipRe);
    const [d] = await t.db.select().from(alertDeliveries).where(eq(alertDeliveries.channelId, c.json().id));
    expect(d).toMatchObject({ status: "delivered", attempts: 1, httpStatus: 200 });
    const ev = await call(t.app, "GET", "/v1/alerts/events", { cookie: org.cookie, query: { ruleId: r.json().id } });
    expect(ev.json().items).toHaveLength(1);
    expect(ev.body).not.toContain(TG_TOKEN);
    expect(t.logs.join("\n")).not.toContain(TG_TOKEN);
  });

  it("webhook secrets are encrypted at rest, never returned, and a generated secret is shown exactly once", async () => {
    const org = await register(t.app, "ws");
    const mk = await call(t.app, "POST", "/v1/alerts/channels", { cookie: org.cookie, ip: rip(), body: { type: "webhook", name: "g", url: `${rbase}/ws/${org.orgId}` } });
    expect(mk.statusCode).toBe(201);
    const generated = mk.json().secret as string;
    expect(generated).toMatch(/^whsec_/);
    const [row] = await t.db.select().from(alertChannels).where(eq(alertChannels.id, mk.json().id));
    expect(row?.secretEnc).not.toContain(generated);
    expect(decryptSecret(channelKey(t.app.config), row!.secretEnc!)).toBe(generated);
    const again = await call(t.app, "GET", "/v1/alerts/channels", { cookie: org.cookie });
    expect(again.body).not.toContain(generated);
    expect(again.json().items[0]).toMatchObject({ secretSet: true });
    expect(again.json().items[0]).not.toHaveProperty("secret");
    const own = await call(t.app, "POST", "/v1/alerts/channels", { cookie: org.cookie, ip: rip(), body: { type: "webhook", name: "o", url: `${rbase}/ws/${org.orgId}`, secret: SECRET } });
    expect(own.json()).not.toHaveProperty("secret");
    expect(t.logs.join("\n")).not.toContain(generated);
    expect(t.logs.join("\n")).not.toContain(SECRET);
  });
});

describe.skipIf(!chUp)("test-send and delivery history", () => {
  it("test-send delivers a signed alert.test, records it, and reports retries on failure", async () => {
    const org = await register(t.app, "ts");
    const path = `/ts/${org.orgId}`;
    const c = await call(t.app, "POST", "/v1/alerts/channels", { cookie: org.cookie, ip: rip(), body: { type: "webhook", name: "h", url: `${rbase}${path}`, secret: SECRET } });
    const id = c.json().id as string;
    const ok = await call(t.app, "POST", `/v1/alerts/channels/${id}/test`, { cookie: org.cookie, ip: rip() });
    expect(ok.statusCode, ok.body).toBe(200);
    checkResponse("/alerts/channels/{id}/test", "post", ok);
    expect(ok.json()).toMatchObject({ channelId: id, status: "delivered", attempts: 1, httpStatus: 200, error: null });
    const hit = hits.find((h) => h.path === path)!;
    expect(verifySig(hit)).toBe(true);
    expect(JSON.parse(hit.body)).toMatchObject({ type: "alert.test", rule: null });
    // failing receiver: 3 attempts, status failed, still HTTP 200
    respond = (p) => (p === path ? 503 : 200);
    const bad = await call(t.app, "POST", `/v1/alerts/channels/${id}/test`, { cookie: org.cookie, ip: rip() });
    respond = () => 200;
    expect(bad.statusCode).toBe(200);
    expect(bad.json()).toMatchObject({ status: "failed", attempts: 3, httpStatus: 503, error: "http_503" });
    // unknown / foreign channel
    expect((await call(t.app, "POST", `/v1/alerts/channels/${randomUUID()}/test`, { cookie: org.cookie, ip: rip() })).statusCode).toBe(404);
    const other = await register(t.app, "ts2");
    expect((await call(t.app, "POST", `/v1/alerts/channels/${id}/test`, { cookie: other.cookie, ip: rip() })).statusCode).toBe(404);
  });

  it("test-send is rate limited (10 per minute per org -> 429)", async () => {
    const org = await register(t.app, "rl");
    const c = await call(t.app, "POST", "/v1/alerts/channels", { cookie: org.cookie, ip: rip(), body: { type: "webhook", name: "h", url: `${rbase}/rl/${org.orgId}`, secret: SECRET } });
    const codes: number[] = [];
    for (let i = 0; i < 11; i++) codes.push((await call(t.app, "POST", `/v1/alerts/channels/${c.json().id}/test`, { cookie: org.cookie, ip: rip() })).statusCode);
    expect(codes.slice(0, 10).every((x) => x === 200)).toBe(true);
    expect(codes[10]).toBe(429);
  });

  it("GET /alerts/events lists fired alerts with deliveries, filters by rule/time, and paginates", async () => {
    const p = placed.find((x) => x.c.fires && x.scenario.type === "bot_rate_spike")!;
    const res = await call(t.app, "GET", "/v1/alerts/events", { cookie: p.org.cookie });
    expect(res.statusCode).toBe(200);
    checkResponse("/alerts/events", "get", res);
    const j = res.json();
    expect(j.items).toHaveLength(1);
    expect(j.items[0]).toMatchObject({ ruleId: p.ruleId, ruleType: "bot_rate_spike" });
    expect(j.items[0].deliveries).toHaveLength(1);
    expect(j.items[0].deliveries[0]).toMatchObject({ channelId: p.channelId, status: "delivered", attempts: 1 });
    const none = await call(t.app, "GET", "/v1/alerts/events", { cookie: p.org.cookie, query: { ruleId: randomUUID() } });
    expect(none.json().items).toEqual([]);
    const future = await call(t.app, "GET", "/v1/alerts/events", { cookie: p.org.cookie, query: { from: new Date(Date.now() + 3600_000).toISOString() } });
    expect(future.json().items).toEqual([]);
    // pagination (the cooldown test org fired twice)
    const org = await register(t.app, "pg");
    const c = await call(t.app, "POST", "/v1/alerts/channels", { cookie: org.cookie, ip: rip(), body: { type: "webhook", name: "h", url: `${rbase}/pg/${org.orgId}`, secret: SECRET } });
    const r = await call(t.app, "POST", "/v1/alerts/rules", { cookie: org.cookie, ip: rip(), body: { name: "pg", type: "honeypot_hits", threshold: { count: 1 }, cooldownSeconds: 60, channelIds: [c.json().id] } });
    await ch.insert({ table: `${DB}.decision_events`, values: many(org.orgId, 2, { ago: 30, kind: "honeypot" }).map(eventToRow), format: "JSONEachRow" });
    await runAlertsOnce(deps, NOW);
    await runAlertsOnce(deps, new Date(NOW.getTime() + 61_000));
    const p1 = await call(t.app, "GET", "/v1/alerts/events", { cookie: org.cookie, query: { limit: 1, ruleId: r.json().id } });
    expect(p1.json().items).toHaveLength(1);
    expect(p1.json().nextCursor).toBeTruthy();
    const p2 = await call(t.app, "GET", "/v1/alerts/events", { cookie: org.cookie, query: { limit: 1, ruleId: r.json().id, cursor: p1.json().nextCursor } });
    expect(p2.json().items).toHaveLength(1);
    expect(p2.json().items[0].id).not.toBe(p1.json().items[0].id);
    expect(p2.json().nextCursor).toBeNull();
  });
});

describe("SSRF guard on channels", () => {
  it("prod: refuses private, loopback, metadata and plain-http webhook URLs at create (422), accepts a public https URL", async () => {
    const p = await makeEnvWithServices({ AB_CLICKHOUSE_DB: DB });
    try {
      const org = await register(p.app, "ss");
      const bad = [
        "http://hooks.example.com/x", "https://localhost/x", "https://127.0.0.1/x", "https://169.254.169.254/latest/meta-data", "https://10.0.0.8/x",
        "https://192.168.0.9/x", "https://[::1]/x", "https://[fd00:ec2::254]/x", "https://svc.internal/x", "ftp://example.com/x", "https://u:p@example.com/x",
      ];
      for (const url of bad) {
        const r = await call(p.app, "POST", "/v1/alerts/channels", { cookie: org.cookie, ip: rip(), body: { type: "webhook", name: "x", url, secret: SECRET } });
        expect(r.statusCode, url).toBe(422);
        expect(r.json().error.code).toBe("invalid_webhook_url");
      }
      const ok = await call(p.app, "POST", "/v1/alerts/channels", { cookie: org.cookie, ip: rip(), body: { type: "webhook", name: "x", url: "https://hooks.example.com/x", secret: SECRET } });
      expect(ok.statusCode).toBe(201);
      // update is guarded too
      const upd = await call(p.app, "PATCH", `/v1/alerts/channels/${ok.json().id}`, { cookie: org.cookie, ip: rip(), body: { url: "https://169.254.169.254/" } });
      expect(upd.statusCode).toBe(422);
      // a row that bypassed validation (or whose DNS changed) is still refused at delivery, without any connection: 1 attempt
      const [bypass] = await p.db
        .insert(alertChannels)
        .values({ id: randomUUID(), orgId: org.orgId, type: "webhook", name: "legacy", url: "https://169.254.169.254/x", secretEnc: (await p.db.select().from(alertChannels).where(eq(alertChannels.id, ok.json().id)))[0]!.secretEnc })
        .returning();
      const t1 = await call(p.app, "POST", `/v1/alerts/channels/${bypass!.id}/test`, { cookie: org.cookie, ip: rip() });
      expect(t1.statusCode).toBe(200);
      expect(t1.json()).toMatchObject({ status: "failed", attempts: 1, httpStatus: null, error: "blocked_address" });
    } finally {
      await p.close();
    }
  });

  it("dev: http://localhost is accepted for development", async () => {
    const org = await register(t.app, "dv");
    const ok = await call(t.app, "POST", "/v1/alerts/channels", { cookie: org.cookie, ip: rip(), body: { type: "webhook", name: "x", url: "http://localhost:9/x", secret: SECRET } });
    expect(ok.statusCode).toBe(201);
    const bad = await call(t.app, "POST", "/v1/alerts/channels", { cookie: org.cookie, ip: rip(), body: { type: "webhook", name: "x", url: "http://hooks.example.com/x", secret: SECRET } });
    expect(bad.statusCode).toBe(422);
  });

  it("validates channel bodies", async () => {
    const org = await register(t.app, "vb");
    const post = (body: unknown) => call(t.app, "POST", "/v1/alerts/channels", { cookie: org.cookie, ip: rip(), body });
    expect((await post({ type: "webhook", name: "x" })).statusCode).toBe(400);
    expect((await post({ type: "webhook", name: "x", url: "https://hooks.example.com/x", secret: "short" })).statusCode).toBe(400);
    expect((await post({ type: "webhook", name: "x", url: "https://hooks.example.com/x", chatId: "1" })).statusCode).toBe(400);
    expect((await post({ type: "telegram", name: "x", chatId: "1" })).statusCode).toBe(400);
    expect((await post({ type: "telegram", name: "x", botToken: "../../etc/passwd", chatId: "1" })).statusCode).toBe(400);
    expect((await post({ type: "telegram", name: "x", botToken: TG_TOKEN, chatId: "not a chat" })).statusCode).toBe(400);
    expect((await post({ type: "telegram", name: "x", botToken: TG_TOKEN, chatId: "@opsroom", url: "https://hooks.example.com/x" })).statusCode).toBe(400);
    expect((await post({ type: "sms", name: "x" })).statusCode).toBe(400);
  });
});

describe("rules and channels CRUD", () => {
  it("validates thresholds and ownership of channels", async () => {
    const org = await register(t.app, "cr");
    const post = (body: unknown) => call(t.app, "POST", "/v1/alerts/rules", { cookie: org.cookie, ip: rip(), body });
    const created = await post({ name: "r", type: "bot_rate_spike", threshold: {} });
    expect(created.statusCode).toBe(201);
    checkResponse("/alerts/rules", "post", created);
    expect(created.json()).toMatchObject({ threshold: { minFinals: 50, rate: 0.5 }, windowSeconds: 900, cooldownSeconds: 3600, enabled: true, channelIds: [], linkId: null, lastFiredAt: null });
    expect((await post({ name: "r", type: "bot_rate_spike", threshold: { rate: 5 } })).statusCode).toBe(400);
    expect((await post({ name: "r", type: "bot_rate_spike", threshold: { nope: 1 } })).statusCode).toBe(400);
    expect((await post({ name: "r", type: "bogus", threshold: {} })).statusCode).toBe(400);
    expect((await post({ name: "r", type: "canary_hits", threshold: {}, windowSeconds: 30 })).statusCode).toBe(400);
    expect((await post({ name: "r", type: "canary_hits", threshold: {}, cooldownSeconds: 10 })).statusCode).toBe(400);
    expect((await post({ name: "r", type: "canary_hits", threshold: {}, channelIds: [randomUUID()] })).statusCode).toBe(400);
    expect((await post({ name: "r", type: "canary_hits", threshold: {}, linkId: randomUUID() })).statusCode).toBe(400);
    // a channel of another org cannot be attached
    const other = await register(t.app, "cr2");
    const foreign = await call(t.app, "POST", "/v1/alerts/channels", { cookie: other.cookie, ip: rip(), body: { type: "webhook", name: "f", url: "https://hooks.example.com/x", secret: SECRET } });
    expect((await post({ name: "r", type: "canary_hits", threshold: {}, channelIds: [foreign.json().id] })).statusCode).toBe(400);
    // update + list + delete
    const id = created.json().id as string;
    const up = await call(t.app, "PATCH", `/v1/alerts/rules/${id}`, { cookie: org.cookie, ip: rip(), body: { threshold: { minFinals: 5 }, name: "renamed", enabled: false } });
    expect(up.statusCode).toBe(200);
    checkResponse("/alerts/rules/{id}", "patch", up);
    expect(up.json()).toMatchObject({ name: "renamed", enabled: false, threshold: { minFinals: 5, rate: 0.5 } });
    expect((await call(t.app, "PATCH", `/v1/alerts/rules/${id}`, { cookie: org.cookie, ip: rip(), body: {} })).statusCode).toBe(400);
    expect((await call(t.app, "PATCH", `/v1/alerts/rules/${id}`, { cookie: org.cookie, ip: rip(), body: { threshold: { count: 1 } } })).statusCode).toBe(400);
    const list = await call(t.app, "GET", "/v1/alerts/rules", { cookie: org.cookie });
    checkResponse("/alerts/rules", "get", list);
    expect(list.json().items).toHaveLength(1);
    expect((await call(t.app, "GET", "/v1/alerts/rules", { cookie: other.cookie })).json().items).toHaveLength(0);
    expect((await call(t.app, "PATCH", `/v1/alerts/rules/${id}`, { cookie: other.cookie, ip: rip(), body: { name: "x" } })).statusCode).toBe(404);
    expect((await call(t.app, "DELETE", `/v1/alerts/rules/${id}`, { cookie: other.cookie, ip: rip() })).statusCode).toBe(404);
    expect((await call(t.app, "DELETE", `/v1/alerts/rules/${id}`, { cookie: org.cookie, ip: rip() })).statusCode).toBe(204);
    expect((await call(t.app, "DELETE", `/v1/alerts/rules/${id}`, { cookie: org.cookie, ip: rip() })).statusCode).toBe(404);
    expect((await call(t.app, "PATCH", "/v1/alerts/rules/not-a-uuid", { cookie: org.cookie, ip: rip(), body: { name: "x" } })).statusCode).toBe(404);
  });

  it("channel update/delete; deleting a channel detaches it from rules", async () => {
    const org = await register(t.app, "cu");
    const c = await call(t.app, "POST", "/v1/alerts/channels", { cookie: org.cookie, ip: rip(), body: { type: "webhook", name: "a", url: "https://hooks.example.com/a", secret: SECRET } });
    const r = await call(t.app, "POST", "/v1/alerts/rules", { cookie: org.cookie, ip: rip(), body: { name: "r", type: "canary_hits", threshold: {}, channelIds: [c.json().id] } });
    expect(r.json().channelIds).toEqual([c.json().id]);
    const u = await call(t.app, "PATCH", `/v1/alerts/channels/${c.json().id}`, { cookie: org.cookie, ip: rip(), body: { name: "b", enabled: false, url: "https://hooks.example.com/b" } });
    expect(u.statusCode).toBe(200);
    checkResponse("/alerts/channels/{id}", "patch", u);
    expect(u.json()).toMatchObject({ name: "b", enabled: false, url: "https://hooks.example.com/b", secretSet: true });
    expect((await call(t.app, "PATCH", `/v1/alerts/channels/${c.json().id}`, { cookie: org.cookie, ip: rip(), body: { botToken: TG_TOKEN } })).statusCode).toBe(400);
    expect((await call(t.app, "DELETE", `/v1/alerts/channels/${c.json().id}`, { cookie: org.cookie, ip: rip() })).statusCode).toBe(204);
    const rules = await call(t.app, "GET", "/v1/alerts/rules", { cookie: org.cookie });
    expect(rules.json().items[0].channelIds).toEqual([]);
  });
});

describe("RBAC and API key scope matrix (every alerts route)", () => {
  let owner: Session;
  let ruleId: string;
  let channelId: string;
  let adminKey: string;
  let readOnlyKey: string;
  let otherScopeKey: string;
  const ROLES = ["viewer", "member", "admin", "owner"] as const;
  beforeAll(async () => {
    owner = await register(t.app, "rb");
    const c = await call(t.app, "POST", "/v1/alerts/channels", { cookie: owner.cookie, ip: rip(), body: { type: "webhook", name: "c", url: `${rbase}/rb/${owner.orgId}`, secret: SECRET } });
    channelId = c.json().id;
    const r = await call(t.app, "POST", "/v1/alerts/rules", { cookie: owner.cookie, ip: rip(), body: { name: "r", type: "canary_hits", threshold: {}, channelIds: [channelId] } });
    ruleId = r.json().id;
    const mk = async (scopes: string[]) => (await call(t.app, "POST", "/v1/api-keys", { cookie: owner.cookie, ip: rip(), body: { name: "k", scopes } })).json().key as string;
    adminKey = await mk(["alerts:write"]);
    readOnlyKey = await mk(["analytics:read"]);
    otherScopeKey = await mk(["risk:write", "links:write"]);
  });

  const ops: { name: string; write: boolean; run: (h: { cookie?: string; headers?: Record<string, string> }) => ReturnType<typeof call>; ok: number[] }[] = [
    { name: "GET /alerts/rules", write: false, ok: [200], run: (h) => call(t.app, "GET", "/v1/alerts/rules", { ...h, ip: rip() }) },
    { name: "GET /alerts/channels", write: false, ok: [200], run: (h) => call(t.app, "GET", "/v1/alerts/channels", { ...h, ip: rip() }) },
    { name: "GET /alerts/events", write: false, ok: [200], run: (h) => call(t.app, "GET", "/v1/alerts/events", { ...h, ip: rip() }) },
    { name: "POST /alerts/rules", write: true, ok: [201], run: (h) => call(t.app, "POST", "/v1/alerts/rules", { ...h, ip: rip(), body: { name: "n", type: "canary_hits", threshold: {} } }) },
    { name: "PATCH /alerts/rules/:id", write: true, ok: [200], run: (h) => call(t.app, "PATCH", `/v1/alerts/rules/${ruleId}`, { ...h, ip: rip(), body: { name: "n2" } }) },
    { name: "DELETE /alerts/rules/:id", write: true, ok: [204], run: async (h) => {
      const tmp = await call(t.app, "POST", "/v1/alerts/rules", { cookie: owner.cookie, ip: rip(), body: { name: "tmp", type: "canary_hits", threshold: {} } });
      return call(t.app, "DELETE", `/v1/alerts/rules/${tmp.json().id}`, { ...h, ip: rip() });
    } },
    { name: "POST /alerts/channels", write: true, ok: [201], run: (h) => call(t.app, "POST", "/v1/alerts/channels", { ...h, ip: rip(), body: { type: "webhook", name: "n", url: `${rbase}/rb/${owner.orgId}`, secret: SECRET } }) },
    { name: "PATCH /alerts/channels/:id", write: true, ok: [200], run: (h) => call(t.app, "PATCH", `/v1/alerts/channels/${channelId}`, { ...h, ip: rip(), body: { name: "n2" } }) },
    { name: "DELETE /alerts/channels/:id", write: true, ok: [204], run: async (h) => {
      const tmp = await call(t.app, "POST", "/v1/alerts/channels", { cookie: owner.cookie, ip: rip(), body: { type: "webhook", name: "tmp", url: `${rbase}/rb/tmp`, secret: SECRET } });
      return call(t.app, "DELETE", `/v1/alerts/channels/${tmp.json().id}`, { ...h, ip: rip() });
    } },
    { name: "POST /alerts/channels/:id/test", write: true, ok: [200], run: (h) => call(t.app, "POST", `/v1/alerts/channels/${channelId}/test`, { ...h, ip: rip() }) },
  ];

  it.each(ops.map((o) => [o.name, o] as const))("%s: unauthenticated 401", async (_n, o) => {
    expect((await o.run({})).statusCode).toBe(401);
  });

  /** A new member of the owner's org with `role` (invite + accept, like the members tests). */
  async function member(role: (typeof ROLES)[number]): Promise<Session> {
    const email = `${uniq("rbm")}@example.com`;
    const inv = await call(t.app, "POST", "/v1/org/members", { cookie: owner.cookie, ip: rip(), body: { email, name: "M", role } });
    expect(inv.statusCode, inv.body).toBe(201);
    const token = new URL(inv.json().inviteUrl).searchParams.get("token") ?? "";
    const acc = await call(t.app, "POST", "/v1/auth/accept-invite", { ip: rip(), body: { token, password: "correct-horse-battery", name: "M" } });
    expect(acc.statusCode, acc.body).toBe(200);
    return { cookie: cookieOf(acc), userId: acc.json().user.id, orgId: acc.json().org.id, email };
  }

  for (const role of ROLES) {
    it(`session role ${role}: reads allowed, writes ${role === "admin" || role === "owner" ? "allowed" : "403"}`, async () => {
      const s = await member(role);
      expect(s.orgId).toBe(owner.orgId);
      for (const o of ops) {
        const res = await o.run({ cookie: s.cookie });
        const allowed = !o.write || role === "admin" || role === "owner";
        expect(res.statusCode, `${role} ${o.name}`).toBe(allowed ? o.ok[0] : 403);
      }
    });
  }

  it("API key alerts:write (creator: owner) may read and write; other scopes get 403 insufficient_scope", async () => {
    for (const o of ops) {
      const res = await o.run({ headers: { authorization: `Bearer ${adminKey}` } });
      expect(res.statusCode, `key ${o.name}`).toBe(o.ok[0]);
    }
    for (const bad of [readOnlyKey, otherScopeKey]) {
      for (const o of ops) {
        const res = await o.run({ headers: { authorization: `Bearer ${bad}` } });
        expect(res.statusCode, `badkey ${o.name}`).toBe(403);
        expect(res.json().error.code).toBe("insufficient_scope");
      }
    }
  });

  it("an alerts:write key whose creator was demoted to viewer can read but not write (role is re-read)", async () => {
    const s = await register(t.app, "dm");
    const k = (await call(t.app, "POST", "/v1/api-keys", { cookie: s.cookie, ip: rip(), body: { name: "k", scopes: ["alerts:write"] } })).json().key as string;
    await setRole(t.db, s, "viewer");
    const h = { authorization: `Bearer ${k}` };
    expect((await call(t.app, "GET", "/v1/alerts/rules", { headers: h })).statusCode).toBe(200);
    expect((await call(t.app, "POST", "/v1/alerts/rules", { headers: h, ip: rip(), body: { name: "n", type: "canary_hits", threshold: {} } })).statusCode).toBe(403);
  });

  it("writes need JSON and an allowed Origin", async () => {
    const r = await call(t.app, "POST", "/v1/alerts/rules", { cookie: owner.cookie, ip: rip(), origin: "https://evil.example", body: { name: "n", type: "canary_hits", threshold: {} } });
    expect(r.statusCode).toBe(403);
  });
});
