import { assertIdentifier } from "./migrate.js";

/** Ranges longer than this are served from the hourly rollup (edges still read raw rows). */
export const ROLLUP_THRESHOLD_MS = 48 * 3600_000;
const HOUR = 3600_000;

export type Interval = "minute" | "hour" | "day";
export const INTERVAL_MS: Record<Interval, number> = { minute: 60_000, hour: HOUR, day: 24 * HOUR };

/** Breakdown dimension name -> column. The only identifiers ever interpolated into SQL. */
export const DIMENSIONS = {
  country: "country",
  device_type: "device_type",
  os: "os",
  browser: "browser",
  category: "category",
  asn_class: "asn_class",
  action: "action",
} as const;
export type Dimension = keyof typeof DIMENSIONS;

export interface Query {
  sql: string;
  params: Record<string, string | number | string[]>;
}

export interface Scope {
  db: string;
  orgId: string;
  linkId?: string;
  from: Date;
  to: Date;
  /** Clock used for the 60 s unresolved rule (default: now). */
  now?: Date;
  /** Force the raw or rollup read path (tests); default `auto`. */
  path?: PathMode;
}

/** `YYYY-MM-DD HH:MM:SS.mmm` in UTC, for `DateTime64(3, 'UTC')` parameters. */
export function chDate(d: Date): string {
  const iso = d.toISOString();
  return `${iso.slice(0, 10)} ${iso.slice(11, 23)}`;
}

export const floorHour = (d: Date): Date => new Date(Math.floor(d.getTime() / HOUR) * HOUR);
export const ceilHour = (d: Date): Date => new Date(Math.ceil(d.getTime() / HOUR) * HOUR);

const DT = "DateTime64(3, 'UTC')";

/** A sensor-phase event is matched to its request when it arrives within this time after the request window. */
export const SENSOR_WINDOW_S = 3600;

/** A request that was served the sensor page is "unresolved" when no sensor-phase event arrived within this time. */
export const UNRESOLVED_AFTER_MS = 60_000;

/** A request that was served a PoW/puzzle page is "unresolved" when no challenge-phase event arrived within this time (architecture 16.8). */
export const UNRESOLVED_CHALLENGE_AFTER_MS = 120_000;

/** Outcomes of events that serve an interstitial page: they are never a final verdict. */
export const PAGE_OUTCOMES = ["sensor", "pow", "puzzle"] as const;
const PAGES = `('${PAGE_OUTCOMES.join("', '")}')`;

/**
 * Pseudo action of Milestone 1 `challenge_pass` events (phase request) in the facts: they add to `human` and
 * `passed` but never to `clicks` or `finals`.
 */
export const PASS = "CHALLENGE_PASS";

type FactDim = "action" | "category" | "country" | "device_type" | "os" | "browser" | "asn_class" | "link_id";

// Per-event predicates (architecture 15.8, 16.8). They are mirrored in migration 005 (rollup views); a test compares both paths.
// The final verdict of a request is its latest phase event (challenge > sensor > request). Per event: an event that serves an
// interstitial page (outcome sensor | pow | puzzle) is not final, behaviour (beacon) and honeypot events never are.
const DECISION_TYPES = "('decision', 'challenge_pass', 'challenge_fail')";
const IS_REQ = "(phase = 'request' AND event_type = 'decision')";
const IS_SENS = `(phase = 'sensor' AND event_type IN ${DECISION_TYPES})`;
const IS_CHAL = `(phase = 'challenge' AND event_type IN ${DECISION_TYPES})`;
const IS_PASS = "(phase = 'request' AND event_type = 'challenge_pass')";
const IS_BEACON = "(phase = 'beacon' AND event_type = 'behavior')";
const FINAL = `((${IS_REQ} OR ${IS_SENS} OR ${IS_CHAL}) AND outcome NOT IN ${PAGES})`;
const HUMAN = "(is_human OR event_type = 'challenge_pass')";

/**
 * Counters of the facts. clicks = request-phase decisions. finals = events carrying the final verdict of a request
 * (request/sensor/challenge-phase events that did not serve an interstitial page). human / bots = the final
 * verdict (M1 challenge_pass events add to human only). A request that served a page is counted in neither
 * until its next-phase event arrives. challenge_* / pow_served / honeypot_hits / canary_hits are the M3 counters.
 */
const COUNTER_SQL = {
  clicks: IS_REQ,
  finals: FINAL,
  human: `((${FINAL} OR ${IS_PASS}) AND ${HUMAN})`,
  bots: `(${FINAL} AND NOT verified_agent AND NOT ${HUMAN} AND (action IN ('BLOCK','DECEIVE') OR ((${IS_SENS} OR ${IS_CHAL}) AND event_type = 'challenge_fail')))`,
  challenged: `(${IS_REQ} AND action = 'CHALLENGE')`,
  passed: IS_PASS,
  sensor_checked: `(${IS_REQ} AND outcome = 'sensor')`,
  sensor_resolved: IS_SENS,
  whitelisted: `(${IS_REQ} AND whitelisted)`,
  verified_agents: `(${IS_REQ} AND verified_agent)`,
  challenge_passed: `(${IS_CHAL} AND event_type = 'challenge_pass')`,
  challenge_failed: `(${IS_CHAL} AND event_type = 'challenge_fail')`,
  pow_served: `((${IS_REQ} OR ${IS_SENS}) AND outcome = 'pow')`,
  honeypot_hits: "(event_type = 'honeypot')",
  canary_hits: `(${IS_REQ} AND arrayExists(x -> x.id = 'l8.canary.hit', signals))`,
} as const;
export type Counter = keyof typeof COUNTER_SQL;

/** Where the facts of a scope are read from. `auto` = raw up to 48 h, rollup (+ raw edges) beyond; the others force a path (tests). */
export type PathMode = "auto" | "raw" | "rollup";

interface Plan {
  /** hour-aligned window served from the rollup, if any */
  mid?: { a: Date; b: Date };
  /** windows served from raw rows */
  raw: { from: Date; to: Date }[];
}

/**
 * Decide the read plan. The rollup window ends at least 120 s before `now` so that requests still waiting for their
 * next-phase event (not yet unresolved) are only ever read from raw rows.
 */
export function planScope(s: Scope, granularity: "minute" | "hour" = "hour"): Plan {
  const mode = s.path ?? "auto";
  const full: Plan = { raw: [{ from: s.from, to: s.to }] };
  if (mode === "raw" || (granularity === "minute" && mode === "auto")) return full;
  if (mode === "auto" && s.to.getTime() - s.from.getTime() <= ROLLUP_THRESHOLD_MS) return full;
  const now = s.now ?? new Date();
  const a = ceilHour(s.from);
  const b = new Date(Math.min(floorHour(s.to).getTime(), floorHour(new Date(now.getTime() - UNRESOLVED_CHALLENGE_AFTER_MS)).getTime()));
  if (a.getTime() >= b.getTime()) return full;
  const raw: Plan["raw"] = [];
  if (s.from.getTime() < a.getTime()) raw.push({ from: s.from, to: a });
  if (b.getTime() < s.to.getTime()) raw.push({ from: b, to: s.to });
  return { mid: { a, b }, raw };
}

/**
 * Sub-select producing `(t, <dims>, <counters>)` for [from, to). Short ranges read the raw table; long ranges read the
 * rollup for the hour-aligned middle and raw rows for the (at most two) partial edge windows, so results are exact in both modes.
 */
export function factsQuery(s: Scope, dims: readonly FactDim[], counters: readonly Counter[], granularity: "minute" | "hour"): Query {
  const cols = dims.map((d) => assertIdentifier(d));
  const groupList = ["t", ...cols].join(", ");
  const db = assertIdentifier(s.db);
  const link = s.linkId !== undefined ? " AND link_id = {linkId:String}" : "";
  const params: Query["params"] = { orgId: s.orgId };
  if (s.linkId !== undefined) params.linkId = s.linkId;
  const bucket = granularity === "minute" ? "toStartOfMinute(ts)" : "toStartOfHour(ts)";
  const selDims = cols.map((c) => (c === "action" ? `if(${IS_PASS}, '${PASS}', action) AS action` : c)).join(", ");
  const selList = selDims ? `${selDims}, ` : "";
  const rawCounters = counters.map((c) => `sum(toUInt64(${COUNTER_SQL[c]})) AS ${c}`).join(", ");
  const rollCounters = counters.map((c) => `sum(${c}) AS ${c}`).join(", ");
  const colList = cols.length ? `${cols.join(", ")}, ` : "";

  const plan = planScope(s, granularity);
  const parts: string[] = [];
  plan.raw.forEach((w, i) => {
    params[`rf${i}`] = chDate(w.from);
    params[`rt${i}`] = chDate(w.to);
    parts.push(
      `SELECT ${bucket} AS t, ${selList}${rawCounters} FROM ${db}.decision_events ` +
        `WHERE org_id = {orgId:String}${link} AND (phase IN ('sensor', 'challenge') OR event_type IN ('decision','challenge_pass','honeypot')) ` +
        `AND ts >= {rf${i}:${DT}} AND ts < {rt${i}:${DT}} GROUP BY ${groupList}`,
    );
  });
  if (plan.mid) {
    params.rollFrom = chDate(plan.mid.a);
    params.rollTo = chDate(plan.mid.b);
    parts.unshift(
      `SELECT hour AS t, ${colList}${rollCounters} FROM ${db}.decision_rollup3 ` +
        `WHERE org_id = {orgId:String}${link} AND hour >= {rollFrom:${DT}} AND hour < {rollTo:${DT}} GROUP BY ${groupList}`,
    );
  }
  return { sql: parts.join(" UNION ALL "), params };
}

/**
 * Number of unresolved requests: requests of the window whose latest event served an interstitial page and that got no
 * final verdict - sensor page (`outcome = sensor`) older than 60 s without a sensor-phase event, PoW/puzzle page
 * (`outcome` pow|puzzle) older than 120 s without a challenge-phase event (architecture 15.8, 16.8). Exact on raw rows
 * (a later-phase event is looked up within 1 h after the request window). On the rollup window it is `sum(clicks) - sum(finals)`,
 * with a raw-row correction for requests whose click and final verdict fall on different sides of the window edges (exact).
 */
export function unresolvedQuery(s: Scope): Query {
  const f = factsQuery(s, [], [], "hour"); // for the shared params/plan only
  const db = assertIdentifier(s.db);
  const link = s.linkId !== undefined ? " AND link_id = {linkId:String}" : "";
  const plan = planScope(s, "hour");
  const now = s.now ?? new Date();
  const params: Query["params"] = {
    ...f.params,
    cutS: chDate(new Date(now.getTime() - UNRESOLVED_AFTER_MS)),
    cutC: chDate(new Date(now.getTime() - UNRESOLVED_CHALLENGE_AFTER_MS)),
  };
  const terms: string[] = [];
  plan.raw.forEach((_w, i) => {
    terms.push(
      `(SELECT count() FROM (SELECT request_id, max(ts) AS last_ts, argMax(outcome, ts) AS last_outcome, ` +
        `countIf(${FINAL}) AS finals, countIf(${IS_REQ} AND ts >= {rf${i}:${DT}} AND ts < {rt${i}:${DT}}) AS in_window ` +
        `FROM ${db}.decision_events WHERE org_id = {orgId:String}${link} AND ts >= {rf${i}:${DT}} AND ts < {rt${i}:${DT}} + INTERVAL ${SENSOR_WINDOW_S} SECOND ` +
        `AND (${IS_REQ} OR ${IS_SENS} OR ${IS_CHAL}) GROUP BY request_id ` +
        `HAVING in_window > 0 AND finals = 0 AND last_ts <= if(last_outcome = 'sensor', {cutS:${DT}}, {cutC:${DT}})))`,
    );
  });
  if (plan.mid) {
    params.rollFrom = chDate(plan.mid.a);
    params.rollTo = chDate(plan.mid.b);
    // `sum(clicks) - sum(finals)` is exact except for requests whose click and final verdict fall on different sides of the rollup
    // window edges (T-055, fix 17): correct those from the raw rows within one sensor window of each edge.
    const zone = (p: string) => `(ts >= {${p}:${DT}} - INTERVAL ${SENSOR_WINDOW_S} SECOND AND ts < {${p}:${DT}} + INTERVAL ${SENSOR_WINDOW_S} SECOND)`;
    const inWin = `ts >= {rollFrom:${DT}} AND ts < {rollTo:${DT}}`;
    terms.push(
      `(SELECT greatest(toInt64(0), toInt64(sum(clicks)) - toInt64(sum(finals)) + ` +
        `(SELECT toInt64(sum(u)) - toInt64(sum(r)) FROM (SELECT request_id, ` +
        `toInt64(countIf(${IS_REQ} AND ${inWin}) > 0 AND countIf(${FINAL}) = 0) AS u, ` +
        `toInt64(countIf(${IS_REQ} AND ${inWin})) - toInt64(countIf(${FINAL} AND ${inWin})) AS r ` +
        `FROM ${db}.decision_events WHERE org_id = {orgId:String}${link} AND (${zone("rollFrom")} OR ${zone("rollTo")}) ` +
        `AND (${IS_REQ} OR ${IS_SENS} OR ${IS_CHAL}) GROUP BY request_id HAVING u != r))) ` +
        `FROM ${db}.decision_rollup3 WHERE org_id = {orgId:String}${link} AND hour >= {rollFrom:${DT}} AND hour < {rollTo:${DT}})`,
    );
  }
  // raw-window parameters are produced by factsQuery; reuse them
  return { params, sql: `SELECT ${terms.join(" + ")} AS n` };
}

/** Overview: one row per category with all totals; callers fold them. */
export function overviewQuery(s: Scope): Query {
  const f = factsQuery(
    s, ["category"],
    ["clicks", "human", "bots", "challenged", "passed", "whitelisted", "verified_agents", "sensor_checked", "challenge_passed", "pow_served", "honeypot_hits", "canary_hits"],
    "hour",
  );
  return {
    params: f.params,
    sql:
      `SELECT category, sum(clicks) AS clicks, sum(human) AS human, sum(bots) AS bots, sum(challenged) AS challenged, ` +
      `sum(passed) AS challenged_passed, sum(whitelisted) AS whitelisted, sum(verified_agents) AS verified_agents, ` +
      `sum(sensor_checked) AS sensor_checked, sum(challenge_passed) AS challenge_passed, sum(pow_served) AS pow_served, ` +
      `sum(honeypot_hits) AS honeypot_hits, sum(canary_hits) AS canary_hits FROM (${f.sql}) GROUP BY category`,
  };
}

/** Timeseries rows `(t, total, human, bot, challenged, challenged_passed)` bucketed by `interval` (not gap-filled). */
export function timeseriesQuery(s: Scope, interval: Interval): Query {
  const f = factsQuery(s, [], ["clicks", "human", "bots", "challenged", "passed"], interval === "minute" ? "minute" : "hour");
  const fn = { minute: "toStartOfMinute", hour: "toStartOfHour", day: "toStartOfDay" }[interval];
  return {
    params: f.params,
    sql:
      `SELECT toUnixTimestamp(${fn}(t)) AS t, sum(clicks) AS total, sum(human) AS human, sum(bots) AS bot, ` +
      `sum(challenged) AS challenged, sum(passed) AS challenged_passed FROM (${f.sql}) GROUP BY t ORDER BY t`,
  };
}

/**
 * Breakdown rows `(key, total, human, bot)`; `dimension` must be a key of DIMENSIONS. `human`/`bot` come from the final
 * verdict. `total` is the number of clicks for the request attributes (country, device, os, browser, asn_class) and the
 * number of final verdicts for the verdict dimensions (`category`, `action`), so unresolved requests are not attributed to a category.
 */
export function breakdownQuery(s: Scope, dimension: Dimension, limit = 100): Query {
  const col = DIMENSIONS[dimension];
  const verdictDim = col === "category" || col === "action";
  const f = factsQuery(s, [col], [verdictDim ? "finals" : "clicks", "human", "bots"], "hour");
  // a pass belongs to the CHALLENGE click it resolves
  const keyExpr = col === "action" ? `if(action = '${PASS}', 'CHALLENGE', action)` : col;
  return {
    params: { ...f.params, lim: limit },
    sql:
      `SELECT ${keyExpr} AS key, sum(${verdictDim ? "finals" : "clicks"}) AS total, sum(human) AS human, sum(bots) AS bot ` +
      `FROM (${f.sql}) GROUP BY key HAVING total > 0 OR human > 0 OR bot > 0 ORDER BY total DESC, key ASC LIMIT {lim:UInt32}`,
  };
}

/** Columns of one event as returned by the JSON/CSV export and the SSE feed (DecisionLogEntry). */
export const LOG_COLUMNS = [
  "event_id", "event_type", "request_id", "link_id", "slug", "action", "outcome", "dest_host", "risk", "log_odds",
  "mode", "category", "is_human", "verified_agent", "whitelisted", "country", "asn", "asn_class", "device_type",
  "os", "browser", "ip_hash", "ja4", "degraded", "signals", "phase", "device_hash", "sensor_ms", "sensor_build",
  "kid", "model_log_odds", "model_version", "model_applied", "pow_ms", "variant",
] as const;

const LOG_SELECT = `toString(ts) AS ts_s, ${LOG_COLUMNS.join(", ")}`;

/** Columns of a later-phase event joined onto its request in the decision log. */
export const PHASE_JOIN_COLUMNS = [
  "event_id", "event_type", "phase", "action", "outcome", "risk", "log_odds", "category", "is_human", "verified_agent", "whitelisted",
  "signals", "device_hash", "sensor_ms", "sensor_build", "degraded", "kid", "model_log_odds", "model_version", "model_applied",
  "pow_ms", "variant",
] as const;

export interface DecisionFilter {
  cursor?: { ts: string; id: string };
  limit: number;
}

/** Decision log lookback applied when no `from` is given. */
export const DECISIONS_DEFAULT_LOOKBACK_MS = 30 * 24 * 3600_000;

/**
 * Page of request-phase events ordered `(ts, event_id)` descending (limit+1 rows to detect a next page). The sensor-phase
 * event of each row is fetched separately with {@link phaseEventsQuery}, so the page never joins the whole table.
 */
export function decisionsQuery(s: Omit<Scope, "from" | "to"> & { from?: Date; to?: Date }, f: DecisionFilter): Query {
  const params: Query["params"] = { orgId: s.orgId, lim: f.limit + 1 };
  const where = ["org_id = {orgId:String}", "phase = 'request'", `event_type IN ${DECISION_TYPES}`];
  if (s.linkId !== undefined) {
    where.push("link_id = {linkId:String}");
    params.linkId = s.linkId;
  }
  const from = s.from ?? new Date((s.now ?? new Date()).getTime() - DECISIONS_DEFAULT_LOOKBACK_MS);
  where.push(`ts >= {from:${DT}}`);
  params.from = chDate(from);
  if (s.to) {
    where.push(`ts < {to:${DT}}`);
    params.to = chDate(s.to);
  }
  if (f.cursor) {
    where.push("(ts, event_id) < ({cts:DateTime64(9, 'UTC')}, {cid:UUID})");
    params.cts = f.cursor.ts;
    params.cid = f.cursor.id;
  }
  return {
    params,
    sql:
      `SELECT ${LOG_SELECT} FROM ${assertIdentifier(s.db)}.decision_events WHERE ${where.join(" AND ")} ` +
      `ORDER BY ts DESC, event_id DESC LIMIT {lim:UInt32}`,
  };
}

/**
 * Later-phase events of each given request (sensor, challenge, beacon phase and honeypot hits; columns {@link PHASE_JOIN_COLUMNS} +
 * `request_id` + `ts_s`), oldest first, looked up in the time window of the page (`[minTs, maxTs + 1 h)`) so that it stays a small
 * range scan. The caller groups them per request (phases of the decision log).
 */
export function phaseEventsQuery(
  s: { db: string; orgId: string; linkId?: string }, requestIds: string[], minTs: string, maxTs: string,
): Query {
  return {
    params: {
      orgId: s.orgId, ids: requestIds, minTs, maxTs,
      ...(s.linkId !== undefined ? { linkId: s.linkId } : {}),
    },
    sql:
      `SELECT request_id, toString(ts) AS ts_s, ${PHASE_JOIN_COLUMNS.join(", ")} FROM ${assertIdentifier(s.db)}.decision_events ` +
      `WHERE org_id = {orgId:String}${s.linkId !== undefined ? " AND link_id = {linkId:String}" : ""} ` +
      `AND (phase IN ('sensor', 'challenge', 'beacon') OR event_type = 'honeypot') ` +
      `AND ts >= {minTs:DateTime64(9, 'UTC')} AND ts < {maxTs:DateTime64(9, 'UTC')} + INTERVAL ${SENSOR_WINDOW_S} SECOND ` +
      `AND request_id IN {ids:Array(String)} ORDER BY ts, event_id LIMIT 20 BY request_id`,
  };
}

/**
 * Per-signal hit statistics over final-verdict events (request, sensor and challenge phases without interstitial page: each later phase
 * already lists the prior signals + its new ones) plus the beacon-phase behaviour events (phase `beacon`). Rows `(signal_id, layer, action, phase, hits, points_sum)`; the caller folds them. Served from `decision_signal_rollup`
 * for the hour-aligned middle of long ranges and from raw rows (ARRAY JOIN of the `signals.*` sub-columns) for the rest. The denominator of
 * the hit rate is the number of final verdicts: `factsQuery(s, [], ["finals"])`.
 */
export function signalsQuery(s: Scope): Query {
  const db = assertIdentifier(s.db);
  const link = s.linkId !== undefined ? " AND link_id = {linkId:String}" : "";
  const params: Query["params"] = { orgId: s.orgId };
  if (s.linkId !== undefined) params.linkId = s.linkId;
  const plan = planScope(s, "hour");
  const parts: string[] = [];
  plan.raw.forEach((w, i) => {
    params[`rf${i}`] = chDate(w.from);
    params[`rt${i}`] = chDate(w.to);
    parts.push(
      `SELECT sid AS signal_id, slayer AS layer, action, phase, count() AS hits, sum(toFloat64(spoints)) AS points_sum ` +
        `FROM ${db}.decision_events ARRAY JOIN signals.id AS sid, signals.layer AS slayer, signals.points AS spoints ` +
        `WHERE org_id = {orgId:String}${link} AND ts >= {rf${i}:${DT}} AND ts < {rt${i}:${DT}} ` +
        `AND (${FINAL} OR ${IS_BEACON}) ` +
        `GROUP BY signal_id, layer, action, phase`,
    );
  });
  if (plan.mid) {
    params.rollFrom = chDate(plan.mid.a);
    params.rollTo = chDate(plan.mid.b);
    parts.unshift(
      `SELECT signal_id, layer, action, phase, sum(hits) AS hits, sum(points_sum) AS points_sum FROM ${db}.decision_signal_rollup3 ` +
        `WHERE org_id = {orgId:String}${link} AND hour >= {rollFrom:${DT}} AND hour < {rollTo:${DT}} GROUP BY signal_id, layer, action, phase`,
    );
  }
  return { params, sql: parts.join(" UNION ALL ") };
}

/** Number of final verdicts in the scope (denominator of the signal hit rate): a single `finals` row. */
export function finalsQuery(s: Scope): Query {
  const f = factsQuery(s, [], ["finals"], "hour");
  return { params: f.params, sql: `SELECT sum(finals) AS total FROM (${f.sql})` };
}

/** Export query: ascending order, hard row cap (one row per event, both phases). */
export function exportQuery(s: Scope, maxRows: number): Query {
  return {
    params: {
      orgId: s.orgId, from: chDate(s.from), to: chDate(s.to), lim: maxRows,
      ...(s.linkId !== undefined ? { linkId: s.linkId } : {}),
    },
    sql:
      `SELECT ${LOG_SELECT} FROM ${assertIdentifier(s.db)}.decision_events ` +
      `WHERE org_id = {orgId:String}${s.linkId !== undefined ? " AND link_id = {linkId:String}" : ""} ` +
      `AND ts >= {from:${DT}} AND ts < {to:${DT}} ORDER BY ts, event_id LIMIT {lim:UInt32}`,
  };
}

/** Count and delete statements for the privacy endpoint (scoped to the caller's org). */
export function privacyCountQuery(db: string): string {
  return `SELECT count() AS n FROM ${assertIdentifier(db)}.decision_events WHERE org_id = {orgId:String} AND ip_hash = {ipHash:String}`;
}
/**
 * Privacy deletion statements for one org + ip hash (T-055). Order matters: the request-id based ones (conversions, labels) read
 * decision_events and must run before the events are deleted. login_risk_events carries its own ip_hash.
 */
export function privacyExtraQueries(db: string): { table: string; count: string; delete: string }[] {
  const d = assertIdentifier(db);
  const ids = `SELECT request_id FROM ${d}.decision_events WHERE org_id = {orgId:String} AND ip_hash = {ipHash:String}`;
  return [
    { table: "conversions", count: `SELECT count() AS n FROM ${d}.conversions WHERE org_id = {orgId:String} AND request_id IN (${ids})`, delete: `DELETE FROM ${d}.conversions WHERE org_id = {orgId:String} AND request_id IN (${ids})` },
    { table: "decision_labels", count: `SELECT count() AS n FROM ${d}.decision_labels WHERE org_id = {orgId:String} AND request_id IN (${ids})`, delete: `DELETE FROM ${d}.decision_labels WHERE org_id = {orgId:String} AND request_id IN (${ids})` },
    { table: "login_risk_events", count: `SELECT count() AS n FROM ${d}.login_risk_events WHERE org_id = {orgId:String} AND ip_hash = {ipHash:String}`, delete: `DELETE FROM ${d}.login_risk_events WHERE org_id = {orgId:String} AND ip_hash = {ipHash:String}` },
  ];
}

export function privacyDeleteQuery(db: string): string {
  // ALTER ... DELETE (a mutation, run with mutations_sync): lightweight DELETE is refused on tables with projections (p_log, migration 006).
  return `ALTER TABLE ${assertIdentifier(db)}.decision_events DELETE WHERE org_id = {orgId:String} AND ip_hash = {ipHash:String}`;
}

/** Gap-fill sorted `(t seconds, ...)` rows into a continuous series of buckets covering [from, to). */
export function gapFill<T extends { t: number }>(
  rows: T[], from: Date, to: Date, interval: Interval, zero: (t: number) => T,
): T[] {
  const step = INTERVAL_MS[interval];
  const start = Math.floor(from.getTime() / step) * step;
  const byT = new Map(rows.map((r) => [r.t * 1000, r]));
  const out: T[] = [];
  for (let t = start; t < to.getTime(); t += step) out.push(byT.get(t) ?? zero(t / 1000));
  return out;
}

/** Cursor = base64url("<ts>|<event_id>"); returns undefined when malformed. */
export function encodeCursor(ts: string, id: string): string {
  return Buffer.from(`${ts}|${id}`, "utf8").toString("base64url");
}
export function decodeCursor(c: string): { ts: string; id: string } | undefined {
  const m = /^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{9})\|([0-9a-f-]{36})$/i.exec(Buffer.from(c, "base64url").toString("utf8"));
  return m ? { ts: m[1] as string, id: m[2] as string } : undefined;
}


/** Bucket width (risk points) of the `clickQuality` histogram. */
export const CLICK_QUALITY_BUCKET = 20;

/** Per-request verdict columns shared by the click-quality and conversion queries (events of one request, grouped by `request_id`). */
const VERDICT_RANK = "tuple(multiIf(phase = 'challenge', 2, phase = 'sensor', 1, 0), ts)";
const VERDICT_COLS =
  `argMaxIf(is_human OR event_type = 'challenge_pass', ${VERDICT_RANK}, ${IS_REQ} OR ${IS_SENS} OR ${IS_CHAL}) AS f_human, ` +
  `maxIf(1, ${IS_PASS}) AS m1_pass, ` +
  `argMaxIf(verified_agent, ${VERDICT_RANK}, ${IS_REQ} OR ${IS_SENS} OR ${IS_CHAL}) AS f_verified, ` +
  `argMaxIf(action, ${VERDICT_RANK}, ${IS_REQ} OR ${IS_SENS} OR ${IS_CHAL}) AS f_action, ` +
  `argMaxIf(concat(phase, ':', event_type), ${VERDICT_RANK}, ${IS_REQ} OR ${IS_SENS} OR ${IS_CHAL}) AS f_kind, ` +
  `argMaxIf(outcome, ${VERDICT_RANK}, ${IS_REQ} OR ${IS_SENS} OR ${IS_CHAL}) AS f_outcome`;
/** Verdict of a request from {@link VERDICT_COLS}: human | bot | unresolved (latest event served a page) | other (verified agent, ...). */
const VERDICT_EXPR =
  `multiIf(f_human OR m1_pass, 'human', f_verified, 'other', ` +
  `f_action IN ('BLOCK', 'DECEIVE') OR (f_kind IN ('sensor:challenge_fail', 'challenge:challenge_fail')), 'bot', ` +
  `f_outcome IN ${PAGES}, 'unresolved', 'other')`;

/**
 * Click quality (architecture 16.8): distribution of the beacon behaviour scores (`risk` of `behavior` events, phase beacon) of requests
 * whose final verdict is human. One row `(n, mean, p50, p90, b0..b4)`, `n = 0` when there are no such beacons. Beacon events are
 * sparse (opt-in, one per click id), so the query always reads raw rows: the beacons of the window, joined to the verdict of their
 * request (events from 1 h before the window). Not served from the rollup.
 */
export function clickQualityQuery(s: Scope): Query {
  const db = assertIdentifier(s.db);
  const link = s.linkId !== undefined ? " AND link_id = {linkId:String}" : "";
  const params: Query["params"] = { orgId: s.orgId, from: chDate(s.from), to: chDate(s.to), pre: chDate(new Date(s.from.getTime() - 3600_000)) };
  if (s.linkId !== undefined) params.linkId = s.linkId;
  const buckets = [0, 1, 2, 3, 4].map((i) => `countIf(risk >= ${i * CLICK_QUALITY_BUCKET}${i === 4 ? "" : ` AND risk < ${(i + 1) * CLICK_QUALITY_BUCKET}`}) AS b${i}`).join(", ");
  return {
    params,
    sql:
      `SELECT count() AS n, avg(risk) AS mean, quantile(0.5)(risk) AS p50, quantile(0.9)(risk) AS p90, ${buckets} FROM ` +
      `(SELECT request_id, risk FROM ${db}.decision_events WHERE org_id = {orgId:String}${link} AND ${IS_BEACON} AND ts >= {from:${DT}} AND ts < {to:${DT}}) AS b ` +
      `INNER JOIN (SELECT request_id, ${VERDICT_COLS} FROM ${db}.decision_events WHERE org_id = {orgId:String}${link} ` +
      `AND ts >= {pre:${DT}} AND ts < {to:${DT}} AND (${IS_REQ} OR ${IS_SENS} OR ${IS_CHAL} OR ${IS_PASS}) ` +
      `AND request_id IN (SELECT request_id FROM ${db}.decision_events WHERE org_id = {orgId:String}${link} AND ${IS_BEACON} AND ts >= {from:${DT}} AND ts < {to:${DT}}) ` +
      `GROUP BY request_id HAVING ${VERDICT_EXPR} = 'human') AS h USING request_id`,
  };
}

/** Conversions arrive after the click; only conversions up to this long after the window are matched (the click id lives 7 d). */
export const CONVERSION_LOOKAHEAD_DAYS = 8;

/** Deduplicated conversions (one row per `(org, request, conversion_id)`, newest `ts` wins) joined with the verdict of their request. */
function conversionsJoined(s: Scope): { from: string; params: Query["params"] } {
  const db = assertIdentifier(s.db);
  const link = s.linkId !== undefined ? " AND link_id = {linkId:String}" : "";
  const params: Query["params"] = {
    orgId: s.orgId, from: chDate(s.from), to: chDate(s.to), convTo: chDate(new Date(s.to.getTime() + CONVERSION_LOOKAHEAD_DAYS * 86400_000)),
  };
  if (s.linkId !== undefined) params.linkId = s.linkId;
  const conv =
    `SELECT request_id, conversion_id, argMax(link_id, ts) AS lnk, argMax(value, ts) AS val, argMax(currency, ts) AS cur, ` +
    `max(ts) AS cts, argMax(source, ts) AS source FROM ${db}.conversions WHERE org_id = {orgId:String}${link} ` +
    `AND ts >= {from:${DT}} AND ts < {convTo:${DT}} GROUP BY request_id, conversion_id`;
  const ver =
    `SELECT request_id, ${VERDICT_COLS}, countIf(${IS_REQ} AND ts >= {from:${DT}} AND ts < {to:${DT}}) AS in_window ` +
    `FROM ${db}.decision_events WHERE org_id = {orgId:String}${link} AND ts >= {from:${DT}} AND ts < {to:${DT}} + INTERVAL ${SENSOR_WINDOW_S} SECOND ` +
    `AND (${IS_REQ} OR ${IS_SENS} OR ${IS_CHAL} OR ${IS_PASS}) ` +
    `AND request_id IN (SELECT request_id FROM ${db}.conversions WHERE org_id = {orgId:String}${link} AND ts >= {from:${DT}} AND ts < {convTo:${DT}}) ` +
    `GROUP BY request_id HAVING in_window > 0`;
  return {
    params,
    from: `(${conv}) AS c INNER JOIN (SELECT request_id, ${VERDICT_EXPR} AS verdict FROM (${ver})) AS v USING request_id`,
  };
}

/** Conversions of the clicks in the window by `(link_id, verdict)`: rows `(link_id, verdict, conversions, requests, value)`. */
export function conversionsByVerdictQuery(s: Scope): Query {
  const j = conversionsJoined(s);
  return {
    params: j.params,
    sql: `SELECT lnk AS link_id, verdict, count() AS conversions, uniqExact(request_id) AS requests, sum(val) AS value FROM ${j.from} GROUP BY link_id, verdict`,
  };
}

/** The most recent conversions of requests with a bot verdict (fraud signal). */
export function botConversionsQuery(s: Scope, limit: number): Query {
  const j = conversionsJoined(s);
  return {
    params: { ...j.params, lim: limit },
    sql:
      `SELECT request_id, lnk AS link_id, conversion_id, val AS value, cur AS currency, toString(cts) AS ts_s, source FROM ${j.from} WHERE verdict = 'bot' ` +
      `ORDER BY cts DESC, request_id LIMIT {lim:UInt32}`,
  };
}

/** Default thresholds per mode (architecture 6.1): risk >= challenge -> challenge, risk >= bot -> bot. */
export const MODE_THRESHOLDS = {
  strict: { challenge: 30, bot: 60 },
  balanced: { challenge: 45, bot: 80 },
  permissive: { challenge: 70, bot: 92 },
} as const;

/**
 * Shadow metrics of a model version over the decision events that carry `model_version = version` (all orgs: models are global).
 * Per event the rule-only log-odds are `log_odds` (shadow) or `log_odds - model_log_odds` (applied) and the model log-odds
 * `log_odds + model_log_odds` (shadow) or `log_odds` (applied); risk = 100 / (1 + e^-z). Truth = the request's final verdict
 * (human | bot, see {@link VERDICT_EXPR}); labelled = latest `decision_labels` row. One row of counters, see the model API.
 */
export function shadowMetricsQuery(db: string, version: string, from: Date, to: Date): Query {
  assertIdentifier(db);
  const cls = (r: string) => `multiIf(${r} >= bot_t, 2, ${r} >= ch_t, 1, 0)`;
  const per = (Object.entries(MODE_THRESHOLDS) as [string, { challenge: number; bot: number }][])
    .flatMap(([m, t]) => [
      `countIf(verdict = 'human' AND rm >= ${t.challenge}) AS ${m}_fp_model`,
      `countIf(verdict = 'human' AND rr >= ${t.challenge}) AS ${m}_fp_rule`,
      `countIf(verdict = 'bot' AND rm >= ${t.challenge}) AS ${m}_rec_model`,
      `countIf(verdict = 'bot' AND rr >= ${t.challenge}) AS ${m}_rec_rule`,
      `countIf(verdict = 'bot' AND rm >= ${t.bot}) AS ${m}_botrec_model`,
      `countIf(verdict = 'bot' AND rr >= ${t.bot}) AS ${m}_botrec_rule`,
    ]);
  const events =
    `SELECT request_id, mode, log_odds, model_log_odds, model_applied FROM ${db}.decision_events WHERE model_version = {version:String} ` +
    `AND ts >= {from:${DT}} AND ts < {to:${DT}} AND (${IS_REQ} OR ${IS_SENS} OR ${IS_CHAL})`;
  const ver =
    `SELECT request_id, ${VERDICT_EXPR} AS verdict FROM (SELECT request_id, ${VERDICT_COLS} FROM ${db}.decision_events ` +
    `WHERE ts >= {pre:${DT}} AND ts < {post:${DT}} AND (${IS_REQ} OR ${IS_SENS} OR ${IS_CHAL} OR ${IS_PASS}) ` +
    `AND request_id IN (SELECT request_id FROM (${events})) GROUP BY request_id)`;
  const lab = `SELECT request_id, argMax(label, ts) AS label FROM ${db}.decision_labels WHERE request_id IN (SELECT request_id FROM (${events})) GROUP BY request_id`;
  return {
    params: {
      version, from: chDate(from), to: chDate(to), pre: chDate(new Date(from.getTime() - 3600_000)), post: chDate(new Date(to.getTime() + 3600_000)),
    },
    sql:
      `SELECT count() AS events, avg(abs(model_log_odds)) AS mean_abs, countIf(${cls("rm")} = ${cls("rr")}) AS agree, ` +
      `countIf(${cls("rm")} > ${cls("rr")}) AS to_bot, countIf(${cls("rm")} < ${cls("rr")}) AS to_human, ` +
      `countIf(verdict = 'human') AS humans, countIf(verdict = 'bot') AS bots, ` +
      `countIf((verdict = 'human' AND rm < ch_t) OR (verdict = 'bot' AND rm >= ch_t)) AS final_agree_model, ` +
      `countIf((verdict = 'human' AND rr < ch_t) OR (verdict = 'bot' AND rr >= ch_t)) AS final_agree_rule, ` +
      `countIf(label != '') AS labelled, ` +
      `countIf(label != '' AND ((label = 'bot') = (rr >= 45))) AS labelled_rule_ok, countIf(label != '' AND ((label = 'bot') = (rm >= 45))) AS labelled_model_ok, ` +
      `${per.join(", ")} FROM (SELECT e.request_id AS request_id, ` +
      `multiIf(e.mode = 'strict', 30, e.mode = 'permissive', 70, 45) AS ch_t, multiIf(e.mode = 'strict', 60, e.mode = 'permissive', 92, 80) AS bot_t, ` +
      `e.model_log_odds AS model_log_odds, ` +
      `100 / (1 + exp(-(if(e.model_applied = 1, e.log_odds - e.model_log_odds, e.log_odds)))) AS rr, ` +
      `100 / (1 + exp(-(if(e.model_applied = 1, e.log_odds, e.log_odds + e.model_log_odds)))) AS rm, ` +
      `v.verdict AS verdict, l.label AS label FROM (${events}) AS e ` +
      `LEFT JOIN (${ver}) AS v ON e.request_id = v.request_id LEFT JOIN (${lab}) AS l ON e.request_id = l.request_id)`,
  };
}
