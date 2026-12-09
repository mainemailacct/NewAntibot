import type { DecisionLogEntry } from "./types";

export const FEED_LIMIT = 100;

/** Folds a sensor-phase event into the row of its request-phase event (same request_id). */
export function foldSensor(request: DecisionLogEntry, sensor: DecisionLogEntry): DecisionLogEntry {
  const seen = new Set(request.signals.map((s) => s.id));
  return {
    ...sensor,
    // The stream carries no merged fields: derive them from the row we already hold.
    request_action: sensor.request_action ?? request.action,
    request_risk: sensor.request_risk ?? request.risk,
    request_signals: sensor.request_signals ?? request.signals,
    sensor_signals: sensor.sensor_signals ?? sensor.signals.filter((s) => !seen.has(s.id)),
    sensor_event_id: sensor.sensor_event_id ?? sensor.event_id,
    slug: sensor.slug ?? request.slug,
    ts: request.ts, // the row keeps its place in time; the sensor result is shown beside it
    event_id: request.event_id,
  };
}

const RANK: Record<string, number> = { request: 0, sensor: 1, challenge: 2 };

/** Folds a challenge-phase event into the row (the PoW / puzzle verdict is the final one; beacon and honeypot events never change it). */
export function foldChallenge(row: DecisionLogEntry, challenge: DecisionLogEntry): DecisionLogEntry {
  const seen = new Set(row.signals.map((s) => s.id));
  return {
    ...row,
    ...challenge,
    request_action: row.request_action ?? row.action,
    request_risk: row.request_risk ?? row.risk,
    request_signals: row.request_signals ?? row.signals,
    sensor_signals: row.sensor_signals,
    sensor_event_id: row.sensor_event_id,
    challenge_signals: challenge.challenge_signals ?? challenge.signals.filter((s) => !seen.has(s.id)),
    challenge_event_id: challenge.event_id,
    slug: challenge.slug ?? row.slug,
    ts: row.ts,
    event_id: row.event_id,
  };
}

const isVerdictEvent = (e: DecisionLogEntry) => e.event_type !== "honeypot" && e.event_type !== "behavior";

/**
 * Prepends new entries (newest first), de-duplicates by event_id, caps the length and groups the two phases of one
 * request into a single row: a sensor-phase event replaces its request-phase row in place (phase-1 -> sensor result).
 */
export function mergeFeed(current: DecisionLogEntry[], incoming: DecisionLogEntry[], limit = FEED_LIMIT): DecisionLogEntry[] {
  let rows = [...current];
  const fresh: DecisionLogEntry[] = [];
  for (const e of incoming) {
    const i = rows.findIndex((r) => r.request_id === e.request_id);
    if (i >= 0) {
      const row = rows[i]!;
      if (e.phase === "sensor" && row.phase !== "sensor" && row.phase !== "challenge") rows[i] = foldSensor(row, e);
      else if (e.phase === "challenge" && isVerdictEvent(e) && (RANK[row.phase ?? "request"] ?? 0) < RANK.challenge!) rows[i] = foldChallenge(row, e);
      continue; // duplicate event, or a late request-phase event for an already-resolved row
    }
    const j = fresh.findIndex((r) => r.request_id === e.request_id);
    if (j >= 0) {
      if (e.phase === "sensor" && fresh[j]!.phase !== "sensor") fresh[j] = foldSensor(fresh[j]!, e);
      continue;
    }
    fresh.push(e);
  }
  rows = [...fresh.reverse(), ...rows];
  return rows.slice(0, limit);
}

export function parseDecision(data: string): DecisionLogEntry | null {
  try {
    const v = JSON.parse(data) as Partial<DecisionLogEntry>;
    if (!v || typeof v.event_id !== "string" || typeof v.action !== "string" || !Array.isArray(v.signals)) return null;
    return v as DecisionLogEntry;
  } catch {
    return null;
  }
}

/** True when the row shows a phase-1 action that the sensor changed. */
export function hasTwoPhases(e: Pick<DecisionLogEntry, "request_action" | "phase" | "sensor_event_id">): boolean {
  return e.request_action !== undefined || e.phase === "sensor" || e.sensor_event_id !== undefined;
}
