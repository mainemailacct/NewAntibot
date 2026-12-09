import { DECISIONS_DEFAULT_LOOKBACK_MS, decisionsQuery, type DecisionFilter, type Query, type Scope } from "./queries.js";

/** Widths of the successive time windows of the decision-log scan: the page is usually complete within the first one. */
export const LOG_WINDOWS_MS = [600_000, 2_400_000, 9_600_000, 38_400_000, 153_600_000, 7 * 86_400_000, 30 * 86_400_000] as const;

/** `ts` string of a ClickHouse row (`YYYY-MM-DD HH:MM:SS.fffffffff`, UTC) to a Date (millisecond precision, rounded down). */
function tsToDate(ts: string): Date {
  return new Date(`${ts.slice(0, 10)}T${ts.slice(11, 23)}Z`);
}

/**
 * One page of request-phase decision rows, newest first, in the same shape and order as a single {@link decisionsQuery} (up to `limit + 1`
 * rows so the caller can see whether a next page exists).
 *
 * The raw table is ordered `(org_id, link_id, ts)`, so a single `ORDER BY ts DESC LIMIT n` over 30 days has to read and sort the whole org
 * range (seconds on 10 M rows). Instead the scan walks down in time windows (10 min, then x4 up to 7 d, 30 d), each a small range scan that is
 * sorted on its own, and stops as soon as the page is full. Windows are disjoint and descending, so concatenating their rows keeps the order.
 * The upper bound of the first window is open (or the cursor row's millisecond + 1 ms, the cursor tuple comparison does the exact cut),
 * the lowest bound is the scope's `from` (default: 30 days back).
 */
export async function decisionPage(
  run: (q: Query) => Promise<Record<string, unknown>[]>,
  scope: Omit<Scope, "from" | "to"> & { from?: Date; to?: Date },
  f: DecisionFilter,
): Promise<Record<string, unknown>[]> {
  const now = scope.now ?? new Date();
  const lower = scope.from ?? new Date(now.getTime() - DECISIONS_DEFAULT_LOOKBACK_MS);
  let hi: Date | undefined = scope.to;
  if (f.cursor) {
    const c = new Date(tsToDate(f.cursor.ts).getTime() + 1);
    if (!hi || c < hi) hi = c;
  }
  const want = f.limit + 1;
  const out: Record<string, unknown>[] = [];
  let w = 0;
  for (;;) {
    const base = hi ?? now;
    const width = LOG_WINDOWS_MS[Math.min(w, LOG_WINDOWS_MS.length - 1)] as number;
    const lo = new Date(Math.max(lower.getTime(), base.getTime() - width));
    const last = lo.getTime() <= lower.getTime();
    // a window that starts at the lower bound is closed at `lower` exactly; later windows end where the previous one began
    const q = decisionsQuery({ ...scope, from: lo, ...(hi ? { to: hi } : {}) }, { ...f, limit: want - out.length - 1 });
    out.push(...(await run(q)));
    if (out.length >= want || last) return out.slice(0, want);
    hi = lo;
    w++;
  }
}
