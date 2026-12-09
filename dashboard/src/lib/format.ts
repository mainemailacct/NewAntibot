const compact = new Intl.NumberFormat("en", { notation: "compact", maximumFractionDigits: 1 });
const full = new Intl.NumberFormat("en");

/** 1234 -> "1,234"; >= 100k -> "123.5K". */
export function formatCount(n: number): string {
  if (!Number.isFinite(n)) return "0";
  return Math.abs(n) >= 100_000 ? compact.format(n) : full.format(Math.round(n));
}

/** Ratio in [0,1] -> "81.4%" (one decimal; "<0.1%" for tiny non-zero values). */
export function formatPercent(ratio: number, digits = 1): string {
  if (!Number.isFinite(ratio) || ratio <= 0) return "0%";
  const pct = ratio * 100;
  if (pct < 0.1) return "<0.1%";
  if (pct >= 99.95 && pct < 100) return "99.9%";
  return `${pct.toFixed(digits).replace(/\.0+$/, "")}%`;
}

/** share of part in total, safe for total=0. */
export function share(part: number, total: number): number {
  return total > 0 ? part / total : 0;
}

/** Signed points: +1.25 / -0.80. */
export function formatPoints(p: number): string {
  const s = Math.abs(p).toFixed(2);
  return p > 0 ? `+${s}` : p < 0 ? `−${s}` : s;
}

export function formatRisk(r: number): string {
  return r.toFixed(r >= 99.95 ? 0 : 1);
}

export function formatTime(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "" : d.toLocaleTimeString("en-GB", { hour12: false });
}

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  return d.toLocaleString("en-GB", { dateStyle: "medium", timeStyle: "short" });
}

export function formatDate(iso: string | null | undefined): string {
  if (!iso) return "";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "" : d.toLocaleDateString("en-GB", { dateStyle: "medium" });
}

export function titleCase(s: string): string {
  return s
    .split(/[_\s-]+/)
    .filter(Boolean)
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join(" ");
}

const regionNames =
  typeof Intl !== "undefined" && "DisplayNames" in Intl
    ? new Intl.DisplayNames(["en"], { type: "region" })
    : null;

/** ISO-3166 alpha-2 -> English name; falls back to the code. */
export function countryName(code: string): string {
  if (!/^[A-Z]{2}$/.test(code)) return code || "Unknown";
  try {
    return regionNames?.of(code) ?? code;
  } catch {
    return code;
  }
}
