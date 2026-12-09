import { assertIdentifier } from "../../../src/clickhouse/migrate.js";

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

/**
 * Pseudo action of Milestone 1 `challenge_pass` events (phase request) in the facts: they add to `human` and
 * `passed` but never to `clicks` or `finals`.
 */
export const PASS = "CHALLENGE_PASS";

type FactDim = "action" | "category" | "country" | "device_type" | "os" | "browser" | "asn_class";

// Per-event predicates (architecture 15.8). They are mirrored in migration 004 (rollup view + backfill); a test compares both paths.
const IS_REQ = "(phase = 'request' AND event_type = 'decision')";
const IS_SENS = "(phase = 'sensor')";
const IS_PASS = "(phase = 'request' AND event_type = 'challenge_pass')";
const FINAL = `((${IS_REQ} AND outcome != 'sensor') OR ${IS_SENS})`;
const HUMAN = "(is_human OR event_type = 'challenge_pass')";

/**
 * Counters of the facts. clicks = request-phase decisions. finals = events carrying the final verdict of a request
 * (request-phase decisions that did not serve the sensor page, plus every sensor-phase event). human / bots = the final
 * verdict (M1 challenge_pass events add to human only). A request that served the sensor page is counted in neither
 * until its sensor-phase event arrives.
 */
const COUNTER_SQL = {
  clicks: IS_REQ,
  finals: FINAL,
  human: `((${FINAL} OR ${IS_PASS}) AND ${HUMAN})`,
  bots: `(${FINAL} AND NOT verified_agent AND NOT ${HUMAN} AND (action IN ('BLOCK','DECEIVE') OR (${IS_SENS} AND event_type = 'challenge_fail')))`,
  challenged: `(${IS_REQ} AND action = 'CHALLENGE')`,
  passed: IS_PASS,
  sensor_checked: `(${IS_REQ} AND outcome = 'sensor')`,
  sensor_resolved: IS_SENS,
  whitelisted: `(${IS_REQ} AND whitelisted)`,
  verified_agents: `(${IS_REQ} AND verified_agent)`,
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
 * Decide the read plan. The rollup window ends at least 60 s before `now` so that requests still waiting for their
 * sensor-phase event (not yet unresolved) are only ever read from raw rows.
 */
export function planScope(s: Scope, granularity: "minute" | "hour" = "hour"): Plan {
  const mode = s.path ?? "auto";
  const full: Plan = { raw: [{ from: s.from, to: s.to }] };
  if (mode === "raw" || (granularity === "minute" && mode === "auto")) return full;
  if (mode === "auto" && s.to.getTime() - s.from.getTime() <= ROLLUP_THRESHOLD_MS) return full;
  const now = s.now ?? new Date();
  const a = ceilHour(s.from);
  const b = new Date(Math.min(floorHour(s.to).getTime(), floorHour(new Date(now.getTime() - UNRESOLVED_AFTER_MS)).getTime()));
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
        `WHERE org_id = {orgId:String}${link} AND (phase = 'sensor' OR event_type IN ('decision','challenge_pass')) ` +
        `AND ts >= {rf${i}:${DT}} AND ts < {rt${i}:${DT}} GROUP BY ${groupList}`,
    );
  });
  if (plan.mid) {
    params.rollFrom = chDate(plan.mid.a);
    params.rollTo = chDate(plan.mid.b);
    parts.unshift(
      `SELECT hour AS t, ${colList}${rollCounters} FROM ${db}.decision_rollup ` +
        `WHERE org_id = {orgId:String}${link} AND hour >= {rollFrom:${DT}} AND hour < {rollTo:${DT}} GROUP BY ${groupList}`,
    );
  }
  return { sql: parts.join(" UNION ALL "), params };
}

/**
 * Number of unresolved requests: request-phase `outcome = sensor` older than 60 s with no sensor-phase event
 * (exact on raw rows; a sensor event is looked up within 1 h after the request window). On the rollup window it is `sum(sensor_checked) - sum(sensor_resolved)`, which differs only when a
 * request and its sensor event fall in different hours at the window boundary.
 */
export function unresolvedQuery(s: Scope): Query {
  const f = factsQuery(s, [], [], "hour"); // for the shared params/plan only
  const db = assertIdentifier(s.db);
  const link = s.linkId !== undefined ? " AND link_id = {linkId:String}" : "";
  const plan = planScope(s, "hour");
  const params: Query["params"] = { ...f.params, cut: chDate(new Date((s.now ?? new Date()).getTime() - UNRESOLVED_AFTER_MS)) };
  const terms: string[] = [];
  plan.raw.forEach((_w, i) => {
    terms.push(
      `(SELECT count() FROM ${db}.decision_events WHERE org_id = {orgId:String}${link} AND phase = 'request' AND event_type = 'decision' ` +
        `AND outcome = 'sensor' AND ts >= {rf${i}:${DT}} AND ts < {rt${i}:${DT}} AND ts <= {cut:${DT}} ` +
        `AND request_id NOT IN (SELECT request_id FROM ${db}.decision_events WHERE org_id = {orgId:String}${link} AND phase = 'sensor' ` +
        `AND ts >= {rf${i}:${DT}} AND ts < {rt${i}:${DT}} + INTERVAL ${SENSOR_WINDOW_S} SECOND))`,
    );
  });
  if (plan.mid) {
    params.rollFrom = chDate(plan.mid.a);
    params.rollTo = chDate(plan.mid.b);
    terms.push(
      `(SELECT greatest(toInt64(0), toInt64(sum(sensor_checked)) - toInt64(sum(sensor_resolved))) FROM ${db}.decision_rollup ` +
        `WHERE org_id = {orgId:String}${link} AND hour >= {rollFrom:${DT}} AND hour < {rollTo:${DT}})`,
    );
  }
  // raw-window parameters are produced by factsQuery; reuse them
  return { params: { ...f.params, ...params }, sql: `SELECT ${terms.join(" + ")} AS n` };
}

/** Overview: one row per category with all totals; callers fold them. */
export function overviewQuery(s: Scope): Query {
  const f = factsQuery(s, ["category"], ["clicks", "human", "bots", "challenged", "passed", "whitelisted", "verified_agents", "sensor_checked"], "hour");
  return {
    params: f.params,
    sql:
      `SELECT category, sum(clicks) AS clicks, sum(human) AS human, sum(bots) AS bots, sum(challenged) AS challenged, ` +
      `sum(passed) AS challenged_passed, sum(whitelisted) AS whitelisted, sum(verified_agents) AS verified_agents, ` +
      `sum(sensor_checked) AS sensor_checked FROM (${f.sql}) GROUP BY category`,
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
      `FROM (${f.sql}) GROUP BY key ORDER BY total DESC, key ASC LIMIT {lim:UInt32}`,
  };
}

/** Columns of one event as returned by the JSON/CSV export and the SSE feed (DecisionLogEntry). */
export const LOG_COLUMNS = [
  "event_id", "event_type", "request_id", "link_id", "slug", "action", "outcome", "dest_host", "risk", "log_odds",
  "mode", "category", "is_human", "verified_agent", "whitelisted", "country", "asn", "asn_class", "device_type",
  "os", "browser", "ip_hash", "ja4", "degraded", "signals", "phase", "device_hash", "sensor_ms", "sensor_build",
] as const;

const LOG_SELECT = `toString(ts) AS ts_s, ${LOG_COLUMNS.join(", ")}`;

/** Sensor-phase columns joined onto the request-phase event in the decision log (prefixed `s_`). */
export const SENSOR_JOIN_COLUMNS = [
  "event_id", "event_type", "action", "outcome", "risk", "log_odds", "category", "is_human", "verified_agent", "whitelisted",
  "signals", "device_hash", "sensor_ms", "sensor_build", "degraded",
] as const;

export interface DecisionFilter {
  cursor?: { ts: string; id: string };
  limit: number;
}

/** Decision log lookback applied when no `from` is given. */
export const DECISIONS_DEFAULT_LOOKBACK_MS = 30 * 24 * 3600_000;

/**
 * Page of request-phase events ordered `(ts, event_id)` descending (limit+1 rows to detect a next page). The sensor-phase
 * event of each row is fetched separately with {@link sensorEventsQuery}, so the page never joins the whole table.
 */
export function decisionsQuery(s: Omit<Scope, "from" | "to"> & { from?: Date; to?: Date }, f: DecisionFilter): Query {
  const params: Query["params"] = { orgId: s.orgId, lim: f.limit + 1 };
  const where = ["org_id = {orgId:String}", "phase = 'request'"];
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
 * Latest sensor-phase event (columns {@link SENSOR_JOIN_COLUMNS} + `request_id`) of each given request, looked up in the
 * time window of the page (`[minTs, maxTs + 1 h)`) so that it stays a small range scan.
 */
export function sensorEventsQuery(
  s: { db: string; orgId: string; linkId?: string }, requestIds: string[], minTs: string, maxTs: string,
): Query {
  return {
    params: {
      orgId: s.orgId, ids: requestIds, minTs, maxTs,
      ...(s.linkId !== undefined ? { linkId: s.linkId } : {}),
    },
    sql:
      `SELECT request_id, ${SENSOR_JOIN_COLUMNS.join(", ")} FROM ${assertIdentifier(s.db)}.decision_events ` +
      `WHERE org_id = {orgId:String}${s.linkId !== undefined ? " AND link_id = {linkId:String}" : ""} AND phase = 'sensor' ` +
      `AND ts >= {minTs:DateTime64(9, 'UTC')} AND ts < {maxTs:DateTime64(9, 'UTC')} + INTERVAL ${SENSOR_WINDOW_S} SECOND ` +
      `AND request_id IN {ids:Array(String)} ORDER BY ts DESC LIMIT 1 BY request_id`,
  };
}

/**
 * Per-signal hit statistics over final-verdict events (request phase without sensor page + sensor phase, which already lists prior + new
 * signals). Rows `(signal_id, layer, action, phase, hits, points_sum)`; the caller folds them. Served from `decision_signal_rollup`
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
        `AND (phase = 'sensor' OR (phase = 'request' AND event_type = 'decision' AND outcome != 'sensor')) ` +
        `GROUP BY signal_id, layer, action, phase`,
    );
  });
  if (plan.mid) {
    params.rollFrom = chDate(plan.mid.a);
    params.rollTo = chDate(plan.mid.b);
    parts.unshift(
      `SELECT signal_id, layer, action, phase, sum(hits) AS hits, sum(points_sum) AS points_sum FROM ${db}.decision_signal_rollup ` +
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
export function privacyDeleteQuery(db: string): string {
  return `DELETE FROM ${assertIdentifier(db)}.decision_events WHERE org_id = {orgId:String} AND ip_hash = {ipHash:String}`;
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
