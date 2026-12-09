import { countryName, formatCount, formatPercent, share } from "@/lib/format";
import { BOT, HUMAN, CATEGORY_ORDER, categoryColor, categoryLabel, dimLabel } from "@/lib/palette";
import type { BreakdownRow } from "@/lib/types";
import { EmptyState } from "./ui";

/** Horizontal bars for bot categories; the 8 core categories are always listed so layout is stable. */
export function BotCategoryBars({ data }: { data: Record<string, number> }) {
  const core = CATEGORY_ORDER.filter((c) => !["unknown"].includes(c));
  const keys = [...new Set([...core, ...Object.keys(data)])];
  const total = keys.reduce((a, k) => a + (data[k] ?? 0), 0);
  const max = Math.max(1, ...keys.map((k) => data[k] ?? 0));
  const ordered = keys.sort((a, b) => (data[b] ?? 0) - (data[a] ?? 0) || CATEGORY_ORDER.indexOf(a as never) - CATEGORY_ORDER.indexOf(b as never));
  return (
    <ul className="space-y-2.5" aria-label="Bots by category">
      {ordered.map((k) => {
        const n = data[k] ?? 0;
        return (
          <li key={k} className="grid grid-cols-[9rem_1fr_5.5rem] items-center gap-3 text-sm">
            <span className="truncate text-fg2">{categoryLabel(k)}</span>
            <span className="h-2 overflow-hidden rounded-full bg-surface2">
              <span className="block h-full rounded-full" style={{ width: `${(n / max) * 100}%`, background: categoryColor(k) }} />
            </span>
            <span className="tnum text-right text-fg">
              {formatCount(n)} <span className="text-muted">{formatPercent(share(n, total), 0)}</span>
            </span>
          </li>
        );
      })}
    </ul>
  );
}

/** Table with share bars (human / bot segments), used for countries, devices, OS and browsers. */
export function BreakdownTable({ rows, dimension, limit = 8 }: { rows: BreakdownRow[]; dimension: "country" | "plain"; limit?: number }) {
  if (rows.length === 0) return <EmptyState title="No data in this period" />;
  const sorted = [...rows].sort((a, b) => b.total - a.total).slice(0, limit);
  const grand = rows.reduce((a, r) => a + r.total, 0);
  const max = Math.max(1, ...sorted.map((r) => r.total));
  return (
    <ul className="divide-y divide-line">
      {sorted.map((r) => (
        <li key={r.key} className="grid grid-cols-[minmax(0,9rem)_1fr_4.5rem_3.5rem] items-center gap-3 py-2 text-sm">
          <span className="truncate text-fg">{dimension === "country" ? countryName(r.key) : dimLabel(r.key)}</span>
          <span className="flex h-2 overflow-hidden rounded-full bg-surface2" aria-hidden>
            <span style={{ width: `${(r.human / max) * 100}%`, background: HUMAN }} />
            <span style={{ width: `${(r.bot / max) * 100}%`, background: BOT }} />
          </span>
          <span className="tnum text-right text-fg">{formatCount(r.total)}</span>
          <span className="tnum text-right text-muted">{formatPercent(share(r.total, grand), 1)}</span>
        </li>
      ))}
    </ul>
  );
}
