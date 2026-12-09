import { PHASE_JOIN_COLUMNS } from "../../clickhouse/queries.js";
import { rfc3339 } from "./export.js";

type Signal = { id: string; [k: string]: unknown };

/** A request-phase event as returned by `decisionsQuery`. */
export type RequestRow = Record<string, unknown> & { ts_s: string; event_id: string; request_id: string; action: string; category: string; signals: Signal[] };
/** A later-phase event of a request as returned by `phaseEventsQuery` (sensor, challenge, beacon phase or honeypot hit). */
export type PhaseRow = Record<string, unknown> & {
  request_id: string; ts_s: string; event_id: string; event_type: string; phase: string; action: string; category: string; signals: Signal[];
};
/** @deprecated M2 name of {@link PhaseRow}. */
export type SensorRow = PhaseRow;

/** Phase order of the final verdict (architecture 16.8): challenge > sensor > request. */
const RANK: Record<string, number> = { request: 0, sensor: 1, challenge: 2 };
const DECISION_TYPES = new Set(["decision", "challenge_pass", "challenge_fail"]);

const isDecisionPhase = (e: PhaseRow): boolean => e.phase in RANK && DECISION_TYPES.has(e.event_type);

/**
 * The event carrying the final verdict of a request: the latest phase event by phase order challenge > sensor > request (ties: the
 * later timestamp). `behavior` (beacon) and `honeypot` events never change it.
 */
export function finalEvent(r: RequestRow, others: PhaseRow[]): RequestRow | PhaseRow {
  let best: RequestRow | PhaseRow = r;
  let rank = 0;
  let ts = r.ts_s;
  for (const e of others) {
    if (!isDecisionPhase(e)) continue;
    const k = RANK[e.phase] as number;
    if (k > rank || (k === rank && e.ts_s > ts)) {
      best = e;
      rank = k;
      ts = e.ts_s;
    }
  }
  return best;
}

/** Final-verdict action / category of a request. */
export const finalAction = (r: RequestRow, others: PhaseRow[] = []): string => finalEvent(r, others).action;
export const finalCategory = (r: RequestRow, others: PhaseRow[] = []): string => finalEvent(r, others).category;

const latestOf = (rows: PhaseRow[], phase: string): PhaseRow | undefined => {
  let out: PhaseRow | undefined;
  for (const e of rows) if (e.phase === phase && DECISION_TYPES.has(e.event_type) && (!out || e.ts_s >= out.ts_s)) out = e;
  return out;
};

const summary = (e: { ts_s: string } & Record<string, unknown>) => ({
  ts: rfc3339(e.ts_s), event_id: e.event_id, event_type: e.event_type, phase: e.phase, action: e.action, outcome: e.outcome, risk: e.risk,
});

/**
 * Merge a request-phase event with all of its later-phase events into one DecisionLogEntry (architecture 16.8): the verdict fields
 * (action, outcome, risk, category, is_human, signals, kid, model_*, pow_ms, ...) are the final ones; `request_signals` are the
 * phase-1 signals, `sensor_signals` the signals that first appeared in the sensor phase and `challenge_signals` those first seen in
 * the challenge phase (each later decision lists prior + new signals). `phases` lists every event of the request in time order
 * (request / sensor / challenge / beacon / honeypot), `beacon` carries the post-hoc behaviour score and signals, `honeypot_hits`
 * counts honeypot events. `device_hash`, `kid` come from the latest event that has one; `pow_ms` is the largest.
 */
export function mergeDecision(r: RequestRow, others: PhaseRow[] = []): Record<string, unknown> {
  const { ts_s, ...rest } = r;
  const out: Record<string, unknown> = { ts: rfc3339(ts_s), ...rest };
  const sorted = [...others].sort((a, b) => (a.ts_s < b.ts_s ? -1 : a.ts_s > b.ts_s ? 1 : 0));
  const final = finalEvent(r, sorted);
  const sens = latestOf(sorted, "sensor");
  const chal = latestOf(sorted, "challenge");
  const beacon = [...sorted].reverse().find((e) => e.phase === "beacon" && e.event_type === "behavior");
  const honeypotHits = sorted.filter((e) => e.event_type === "honeypot").length;

  const reqIds = new Set(r.signals.map((x) => x.id));
  const sensIds = new Set([...reqIds, ...(sens?.signals ?? []).map((x) => x.id)]);
  const extra = {
    request_signals: r.signals,
    sensor_signals: (sens?.signals ?? []).filter((x) => !reqIds.has(x.id)),
    challenge_signals: (chal?.signals ?? []).filter((x) => !sensIds.has(x.id)),
    phases: [summary(r), ...sorted.map(summary)],
    beacon: beacon ? { event_id: beacon.event_id, ts: rfc3339(beacon.ts_s), risk: beacon.risk, signals: beacon.signals } : null,
    honeypot_hits: honeypotHits,
  };
  const merged: Record<string, unknown> = { ...out, ...extra };
  if (final !== r) {
    merged.request_action = r.action;
    merged.request_risk = r.risk;
    if (sens) merged.sensor_event_id = sens.event_id;
    if (chal) merged.challenge_event_id = chal.event_id;
    for (const c of PHASE_JOIN_COLUMNS) {
      if (c === "event_id") continue;
      merged[c] = (final as Record<string, unknown>)[c];
    }
  }
  for (const c of ["device_hash", "kid"] as const) {
    const v = [...sorted].reverse().find((e) => typeof e[c] === "string" && e[c] !== "" && isDecisionPhase(e))?.[c];
    if (typeof v === "string" && v !== "") merged[c] = v;
  }
  const pow = Math.max(0, ...sorted.map((e) => Number(e.pow_ms ?? 0)), Number(r.pow_ms ?? 0));
  if (pow > 0) merged.pow_ms = pow;
  return merged;
}
