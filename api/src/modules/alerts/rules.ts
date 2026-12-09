import type { ClickHouseClient } from "@clickhouse/client";
import { z } from "zod";
import { assertIdentifier } from "../../clickhouse/migrate.js";
import { botConversionsQuery, chDate, factsQuery, type Counter, type Query, type Scope } from "../../clickhouse/queries.js";

export const ALERT_RULE_TYPES = [
  "bot_rate_spike", "traffic_spike", "new_asn_flood", "honeypot_hits", "canary_hits",
  "challenge_fail_spike", "credential_stuffing", "verified_agent_drop", "bot_conversions",
] as const;
export type AlertRuleType = (typeof ALERT_RULE_TYPES)[number];

const int = (def: number, min = 1, max = 1e9) => z.number().int().min(min).max(max).default(def);
const rate = (def: number) => z.number().min(0).max(1).default(def);

/**
 * Threshold JSON per rule type (all keys optional, defaults shown; unknown keys are rejected). `window` = the rule's `windowSeconds`
 * ending now; "baseline" = the `baselineWindows` equal windows immediately before it.
 *
 *  - bot_rate_spike        `{minFinals: 50, rate: 0.5}`            fires when finals >= minFinals and bots / finals >= rate
 *  - traffic_spike         `{minClicks: 100, factor: 3, baselineWindows: 4}`   clicks >= minClicks and clicks >= factor * max(1, baseline mean clicks per window)
 *  - new_asn_flood         `{minClicks: 100, lookbackDays: 7}`     an ASN with >= minClicks clicks in the window and no click at all in the previous lookbackDays
 *  - honeypot_hits         `{count: 10}`                           honeypot events >= count
 *  - canary_hits           `{count: 1}`                            canary hits >= count
 *  - challenge_fail_spike  `{count: 20, rate: 0}`                  challenge-phase failures >= count and failures / (failures + passes) >= rate
 *  - credential_stuffing   `{count: 10}`                           operator login events flagged stuffing or spray >= count
 *  - verified_agent_drop   `{minBaseline: 20, dropRatio: 0.5, baselineWindows: 4}`   baseline mean verified-agent clicks >= minBaseline and current <= baseline * (1 - dropRatio)
 *  - bot_conversions       `{count: 1}`                            conversions of requests with a bot verdict, conversion time inside the window, >= count
 */
export const THRESHOLD_SCHEMAS: Record<AlertRuleType, z.ZodType<Record<string, number>>> = {
  bot_rate_spike: z.object({ minFinals: int(50), rate: rate(0.5) }).strict(),
  traffic_spike: z.object({ minClicks: int(100), factor: z.number().min(1).max(1000).default(3), baselineWindows: int(4, 1, 48) }).strict(),
  new_asn_flood: z.object({ minClicks: int(100), lookbackDays: int(7, 1, 90) }).strict(),
  honeypot_hits: z.object({ count: int(10) }).strict(),
  canary_hits: z.object({ count: int(1) }).strict(),
  challenge_fail_spike: z.object({ count: int(20), rate: rate(0) }).strict(),
  credential_stuffing: z.object({ count: int(10) }).strict(),
  verified_agent_drop: z.object({ minBaseline: int(20), dropRatio: z.number().gt(0).max(1).default(0.5), baselineWindows: int(4, 1, 48) }).strict(),
  bot_conversions: z.object({ count: int(1) }).strict(),
};

/** Longest window a rule may use (facts are read from raw rows). */
export const MAX_WINDOW_SECONDS = 7 * 86400;

/** Validate and complete a threshold object for a type (defaults filled in). Throws ZodError. */
export const parseThreshold = (type: AlertRuleType, raw: unknown): Record<string, number> => THRESHOLD_SCHEMAS[type].parse(raw ?? {});

export interface RuleInput {
  orgId: string;
  linkId: string | null;
  type: AlertRuleType;
  threshold: Record<string, number>;
  windowSeconds: number;
}

/** A fired rule: `summary` and `payload` carry counts, rates, link ids and ASNs only (no IPs, user agents or PII). */
export interface Firing {
  summary: string;
  payload: Record<string, unknown>;
}

const num = (v: unknown): number => Number(v ?? 0);
const SETTINGS = { output_format_json_quote_64bit_integers: 0 as const };
const pct = (x: number): string => `${Math.round(x * 1000) / 10}%`;
const mins = (s: number): string => (s % 3600 === 0 ? `${s / 3600} h` : s % 60 === 0 ? `${s / 60} min` : `${s} s`);

async function rows<T>(ch: ClickHouseClient, q: Query): Promise<T[]> {
  const rs = await ch.query({ query: q.sql, query_params: q.params, format: "JSONEachRow", clickhouse_settings: SETTINGS });
  return rs.json<T>();
}

/** Sum of fact counters over `[from, to)`; the fact layer reads raw rows (exact) for the windows rules use. */
async function facts<C extends Counter>(ch: ClickHouseClient, s: Scope, counters: readonly C[]): Promise<Record<C, number>> {
  const q = factsQuery(s, [], counters, "minute");
  const sel = counters.map((c) => `sum(${c}) AS ${c}`).join(", ");
  const [r] = await rows<Record<string, unknown>>(ch, { sql: `SELECT ${sel} FROM (${q.sql})`, params: q.params });
  return Object.fromEntries(counters.map((c) => [c, num(r?.[c])])) as Record<C, number>;
}

/**
 * Evaluate one rule at `now` against ClickHouse database `db`. Returns the firing, or null when the condition does not hold. Cooldown and
 * delivery are the worker's business. Every query is parameterised and scoped to `org_id` (and `link_id` when the rule has one).
 */
export async function evaluateRule(ch: ClickHouseClient, db: string, rule: RuleInput, now: Date): Promise<Firing | null> {
  assertIdentifier(db);
  const w = rule.windowSeconds;
  const to = now;
  const from = new Date(now.getTime() - w * 1000);
  const th = rule.threshold;
  const scope = (f: Date, t: Date): Scope => ({ db, orgId: rule.orgId, ...(rule.linkId ? { linkId: rule.linkId } : {}), from: f, to: t, now });
  const base = { windowSeconds: w, linkId: rule.linkId, from: from.toISOString(), to: to.toISOString() };
  const win = mins(w);

  switch (rule.type) {
    case "bot_rate_spike": {
      const f = await facts(ch, scope(from, to), ["finals", "bots"]);
      const r = f.finals > 0 ? f.bots / f.finals : 0;
      if (f.finals < th.minFinals! || r < th.rate!) return null;
      return { summary: `Bot rate ${pct(r)} (${f.bots} of ${f.finals} verdicts) in the last ${win}, threshold ${pct(th.rate!)}`, payload: { ...base, bots: f.bots, finals: f.finals, botRate: r, threshold: th } };
    }
    case "traffic_spike": {
      const B = th.baselineWindows!;
      const cur = await facts(ch, scope(from, to), ["clicks"]);
      const prev = await facts(ch, scope(new Date(from.getTime() - B * w * 1000), from), ["clicks"]);
      const mean = prev.clicks / B;
      if (cur.clicks < th.minClicks! || cur.clicks < th.factor! * Math.max(1, mean)) return null;
      return { summary: `Traffic ${cur.clicks} clicks in the last ${win}, ${Math.round((cur.clicks / Math.max(1, mean)) * 10) / 10}x the baseline of ${Math.round(mean * 10) / 10}`, payload: { ...base, clicks: cur.clicks, baselineMean: mean, factor: cur.clicks / Math.max(1, mean), threshold: th } };
    }
    case "new_asn_flood": {
      const lookback = new Date(from.getTime() - th.lookbackDays! * 86400_000);
      const link = rule.linkId ? " AND link_id = {linkId:String}" : "";
      const sel = `phase = 'request' AND event_type = 'decision' AND asn != 0 AND org_id = {orgId:String}${link}`;
      const q: Query = {
        params: { orgId: rule.orgId, from: chDate(from), to: chDate(to), lookback: chDate(lookback), minClicks: th.minClicks!, ...(rule.linkId ? { linkId: rule.linkId } : {}) },
        sql:
          `SELECT asn, count() AS clicks FROM ${db}.decision_events WHERE ${sel} AND ts >= {from:DateTime64(3, 'UTC')} AND ts < {to:DateTime64(3, 'UTC')} ` +
          `GROUP BY asn HAVING clicks >= {minClicks:UInt64} AND asn NOT IN (SELECT DISTINCT asn FROM ${db}.decision_events WHERE ${sel} ` +
          `AND ts >= {lookback:DateTime64(3, 'UTC')} AND ts < {from:DateTime64(3, 'UTC')}) ORDER BY clicks DESC, asn LIMIT 5`,
      };
      const r = await rows<{ asn: number; clicks: number }>(ch, q);
      if (r.length === 0) return null;
      const asns = r.map((x) => ({ asn: num(x.asn), clicks: num(x.clicks) }));
      return { summary: `${asns.length} new ASN(s) with at least ${th.minClicks} clicks in the last ${win}: ${asns.map((a) => `AS${a.asn} (${a.clicks})`).join(", ")}`, payload: { ...base, asns, threshold: th } };
    }
    case "honeypot_hits":
    case "canary_hits": {
      const c = rule.type === "honeypot_hits" ? "honeypot_hits" : "canary_hits";
      const f = await facts(ch, scope(from, to), [c]);
      const n = f[c];
      if (n < th.count!) return null;
      const label = c === "honeypot_hits" ? "Honeypot" : "Canary";
      return { summary: `${label} hits: ${n} in the last ${win}, threshold ${th.count}`, payload: { ...base, hits: n, threshold: th } };
    }
    case "challenge_fail_spike": {
      const f = await facts(ch, scope(from, to), ["challenge_failed", "challenge_passed"]);
      const total = f.challenge_failed + f.challenge_passed;
      const r = total > 0 ? f.challenge_failed / total : 0;
      if (f.challenge_failed < th.count! || r < th.rate!) return null;
      return { summary: `${f.challenge_failed} challenge failures (${pct(r)} of ${total}) in the last ${win}, threshold ${th.count}`, payload: { ...base, failed: f.challenge_failed, passed: f.challenge_passed, failRate: r, threshold: th } };
    }
    case "credential_stuffing": {
      const q: Query = {
        params: { orgId: rule.orgId, from: chDate(from), to: chDate(to) },
        sql:
          `SELECT countIf(has(flags, 'stuffing') OR has(flags, 'spray')) AS flagged, countIf(has(flags, 'stuffing')) AS stuffing, countIf(has(flags, 'spray')) AS spray, ` +
          `uniqExactIf(user_hash, has(flags, 'stuffing') OR has(flags, 'spray')) AS users, count() AS events FROM ${db}.login_risk_events ` +
          `WHERE org_id = {orgId:String} AND ts >= {from:DateTime64(3, 'UTC')} AND ts < {to:DateTime64(3, 'UTC')}`,
      };
      const [r] = await rows<Record<string, unknown>>(ch, q);
      const flagged = num(r?.flagged);
      if (flagged < th.count!) return null;
      return { summary: `${flagged} credential-abuse events (${num(r?.stuffing)} stuffing, ${num(r?.spray)} spray, ${num(r?.users)} usernames) in the last ${win}`, payload: { ...base, flagged, stuffing: num(r?.stuffing), spray: num(r?.spray), distinctUsers: num(r?.users), events: num(r?.events), threshold: th } };
    }
    case "verified_agent_drop": {
      const B = th.baselineWindows!;
      const cur = await facts(ch, scope(from, to), ["verified_agents"]);
      const prev = await facts(ch, scope(new Date(from.getTime() - B * w * 1000), from), ["verified_agents"]);
      const mean = prev.verified_agents / B;
      if (mean < th.minBaseline! || cur.verified_agents > mean * (1 - th.dropRatio!)) return null;
      return { summary: `Verified-agent traffic dropped to ${cur.verified_agents} in the last ${win} from a baseline of ${Math.round(mean * 10) / 10}`, payload: { ...base, verifiedAgents: cur.verified_agents, baselineMean: mean, threshold: th } };
    }
    case "bot_conversions": {
      const lookbackFrom = new Date(from.getTime() - 7 * 86400_000); // the click id lives 7 days
      const list = await rows<{ request_id: string; link_id: string; value: number; ts_s: string }>(ch, botConversionsQuery(scope(lookbackFrom, to), 1000));
      const inWindow = list.filter((c) => {
        const t = Date.parse(`${c.ts_s.replace(" ", "T")}Z`);
        return t >= from.getTime() && t < to.getTime();
      });
      if (inWindow.length < th.count!) return null;
      const value = inWindow.reduce((s, c) => s + num(c.value), 0);
      const links = [...new Set(inWindow.map((c) => c.link_id))].slice(0, 5);
      return { summary: `${inWindow.length} conversion(s) from bot-verdict clicks in the last ${win} (value ${Math.round(value * 100) / 100})`, payload: { ...base, conversions: inWindow.length, value, links, threshold: th } };
    }
  }
}
