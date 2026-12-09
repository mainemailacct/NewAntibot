import type { ReactNode } from "react";
import { InfoTip, Skeleton } from "./ui";

export function KpiTile({
  label,
  value,
  sub,
  color,
  loading,
  help,
}: {
  label: string;
  value: ReactNode;
  sub?: ReactNode;
  color?: string;
  loading?: boolean;
  /** Definition shown in a tooltip next to the label. */
  help?: ReactNode;
}) {
  return (
    <div className="rounded-lg border border-line bg-surface p-4">
      <div className="flex items-center gap-2 text-xs font-medium text-muted">
        {color && <span aria-hidden className="h-2 w-2 rounded-full" style={{ background: color }} />}
        {label}
        {help && <InfoTip label={label}>{help}</InfoTip>}
      </div>
      {loading ? (
        <Skeleton className="mt-2 h-8 w-24" />
      ) : (
        <div className="tnum mt-1 text-[26px] font-semibold leading-tight tracking-tight" data-testid={`kpi-${label}`}>
          {value}
        </div>
      )}
      <div className="mt-0.5 h-4 text-xs text-muted">{loading ? null : sub}</div>
    </div>
  );
}
