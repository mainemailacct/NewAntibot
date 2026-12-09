import type { SignalDef, SignalStat } from "./types";

export type PhaseFilter = "all" | "request" | "sensor" | "challenge" | "beacon";

export const PHASES: { value: Exclude<PhaseFilter, "all">; label: string }[] = [
  { value: "request", label: "Request" },
  { value: "sensor", label: "Sensor" },
  { value: "challenge", label: "Challenge" },
  { value: "beacon", label: "Beacon" },
];

export interface SignalRow {
  id: string;
  layer: number;
  hits: number;
  /** Share of final-verdict events containing the signal (phase-filtered when a phase is chosen). */
  rate: number;
  avgPoints: number;
  byAction: Record<string, number>;
  byPhase: Record<string, number>;
  def?: SignalDef;
}

/** Number of final-verdict events behind the stats, recovered from hits / hitRate. */
export function totalFinals(stats: SignalStat[]): number {
  let best = 0;
  for (const s of stats) if (s.hitRate > 0) best = Math.max(best, s.hits / s.hitRate);
  return Math.round(best);
}

/** Joins stats with the catalogue, applies layer/phase/search filters and sorts by hit rate (ties: hits, id). */
export function buildRows(
  stats: SignalStat[],
  defs: SignalDef[],
  opts: { layer: number | "all"; phase: PhaseFilter; query: string; includeSilent: boolean },
): SignalRow[] {
  const finals = totalFinals(stats);
  const byId = new Map(defs.map((d) => [d.id, d]));
  const rows = new Map<string, SignalRow>();
  for (const s of stats) {
    const phaseHits = opts.phase === "all" ? s.hits : (s.byPhase?.[opts.phase] ?? 0);
    rows.set(s.signalId, {
      id: s.signalId,
      layer: s.layer,
      hits: phaseHits,
      rate: opts.phase === "all" ? s.hitRate : finals > 0 ? phaseHits / finals : 0,
      avgPoints: s.avgPoints,
      byAction: s.byAction,
      byPhase: s.byPhase ?? {},
      def: byId.get(s.signalId),
    });
  }
  if (opts.includeSilent) {
    for (const d of defs) if (!rows.has(d.id)) rows.set(d.id, { id: d.id, layer: d.layer, hits: 0, rate: 0, avgPoints: 0, byAction: {}, byPhase: {}, def: d });
  }
  const q = opts.query.trim().toLowerCase();
  return [...rows.values()]
    .filter((r) => (opts.layer === "all" || r.layer === opts.layer) && (opts.includeSilent || r.hits > 0) && (!q || r.id.includes(q) || (r.def?.description.toLowerCase().includes(q) ?? false)))
    .sort((a, b) => b.rate - a.rate || b.hits - a.hits || a.id.localeCompare(b.id));
}
