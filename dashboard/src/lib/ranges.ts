export type RangeKey = "24h" | "7d" | "30d" | "custom";
export type Interval = "minute" | "hour" | "day";

export interface TimeRange {
  key: RangeKey;
  from: string;
  to: string;
}

const HOUR = 3_600_000;
const DAY = 24 * HOUR;

export function presetRange(key: Exclude<RangeKey, "custom">, now = new Date()): TimeRange {
  const span = key === "24h" ? DAY : key === "7d" ? 7 * DAY : 30 * DAY;
  return { key, from: new Date(now.getTime() - span).toISOString(), to: now.toISOString() };
}

/** Bucket size that keeps the series between ~24 and ~200 points. */
export function intervalFor(from: string, to: string): Interval {
  const span = new Date(to).getTime() - new Date(from).getTime();
  if (span <= 6 * HOUR) return "minute";
  if (span <= 8 * DAY) return "hour";
  return "day";
}

/** Converts a `datetime-local`/`date` input value to an ISO string (or null if invalid). */
export function parseInputDate(v: string, endOfDay = false): string | null {
  if (!v) return null;
  const d = new Date(v.length === 10 ? `${v}T${endOfDay ? "23:59:59" : "00:00:00"}` : v);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

export function formatBucket(iso: string, interval: Interval): string {
  const d = new Date(iso);
  if (interval === "day") return d.toLocaleDateString("en-GB", { day: "2-digit", month: "short" });
  if (interval === "hour")
    return d.toLocaleString("en-GB", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", hour12: false });
  return d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", hour12: false });
}
