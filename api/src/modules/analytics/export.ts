/** CSV header of `GET /v1/analytics/export?format=csv` (one row per decision event). */
export const CSV_COLUMNS = [
  "ts", "event_id", "event_type", "request_id", "link_id", "slug", "action", "outcome", "dest_host", "risk",
  "log_odds", "mode", "category", "is_human", "verified_agent", "whitelisted", "country", "asn", "asn_class",
  "device_type", "os", "browser", "ip_hash", "ja4", "degraded", "signals", "phase", "device_hash", "sensor_ms", "sensor_build",
  "kid", "model_log_odds", "model_version", "model_applied", "pow_ms", "variant",
] as const;

/** Columns that are free text; cells starting with a formula character get a leading apostrophe. */
const NUMERIC = new Set(["risk", "log_odds", "asn", "sensor_ms", "model_log_odds", "pow_ms", "variant"]);

/** RFC 4180 cell escaping with spreadsheet formula-injection protection for text cells. */
export function csvCell(column: string, v: unknown): string {
  let s: string;
  if (v === null || v === undefined) s = "";
  else if (Array.isArray(v) && column === "degraded") s = v.join("|");
  else if (typeof v === "object") s = JSON.stringify(v);
  else s = String(v);
  if (!NUMERIC.has(column) && /^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\r\n]/.test(s) ? `"${s.replaceAll('"', '""')}"` : s;
}

export function csvHeader(): string {
  return `${CSV_COLUMNS.join(",")}\r\n`;
}

export function csvRow(row: Record<string, unknown>): string {
  return `${CSV_COLUMNS.map((c) => csvCell(c, row[c])).join(",")}\r\n`;
}

/** `2026-11-24 10:00:00.123456789` -> `2026-11-24T10:00:00.123456789Z`. */
export function rfc3339(chTs: string): string {
  return `${chTs.replace(" ", "T")}Z`;
}
