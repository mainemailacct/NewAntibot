import type { TimeRange } from "@/lib/ranges";

/** Builds the export URL for the current filters (same-origin, cookie-authenticated). */
export function exportUrl(format: "csv" | "json", range: Pick<TimeRange, "from" | "to">, linkId?: string): string {
  const q = new URLSearchParams({ format, from: range.from, to: range.to });
  if (linkId) q.set("linkId", linkId);
  return `/api/analytics/export?${q.toString()}`;
}

const cls = "inline-flex h-8 items-center rounded-md border border-linestrong bg-surface px-2.5 text-[13px] font-medium text-fg hover:bg-surface2";

/** Export of every decision event (both phases) for the selected range and link. */
export function ExportButtons({ range, linkId }: { range: Pick<TimeRange, "from" | "to">; linkId?: string }) {
  const stamp = range.from.slice(0, 10);
  return (
    <div className="flex items-center gap-1.5" role="group" aria-label="Export decisions">
      <span className="text-xs text-muted">Export</span>
      <a href={exportUrl("csv", range, linkId)} download={`antibot-${stamp}.csv`} className={cls} data-testid="export-csv">
        CSV
      </a>
      <a href={exportUrl("json", range, linkId)} download={`antibot-${stamp}.json`} className={cls} data-testid="export-json">
        JSON
      </a>
    </div>
  );
}
