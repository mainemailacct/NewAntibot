"use client";

import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { formatCount } from "@/lib/format";
import { BOT, CHALLENGED, HUMAN } from "@/lib/palette";
import { formatBucket, type Interval } from "@/lib/ranges";
import type { TimeseriesPoint } from "@/lib/types";

const SERIES = [
  { key: "human", label: "Human", color: HUMAN },
  { key: "bot", label: "Bot", color: BOT },
  { key: "challenged", label: "Challenged", color: CHALLENGED },
] as const;

interface TipProps {
  active?: boolean;
  label?: string | number;
  payload?: { dataKey?: string | number; value?: number }[];
}

function Tip({ active, payload, label, interval }: TipProps & { interval: Interval }) {
  if (!active || !payload?.length) return null;
  return (
    <div className="rounded-md border border-line bg-surface px-3 py-2 text-xs shadow-lg">
      <div className="mb-1 font-medium text-fg">{formatBucket(String(label), interval)}</div>
      {SERIES.map((s) => {
        const p = payload.find((x) => x.dataKey === s.key);
        return (
          <div key={s.key} className="flex items-center justify-between gap-4 text-fg2">
            <span className="flex items-center gap-1.5">
              <span aria-hidden className="h-2 w-2 rounded-full" style={{ background: s.color }} />
              {s.label}
            </span>
            <span className="tnum font-medium text-fg">{formatCount(p?.value ?? 0)}</span>
          </div>
        );
      })}
    </div>
  );
}

export function TimeseriesChart({ points, interval, height = 260 }: { points: TimeseriesPoint[]; interval: Interval; height?: number }) {
  const data = points.map((p) => ({ t: p.t, human: p.human, bot: p.bot, challenged: p.challenged }));
  const summary = `Stacked time series of human, bot and challenged clicks, ${points.length} data points.`;
  return (
    <div>
      <div role="img" aria-label={summary} style={{ height }}>
        <ResponsiveContainer width="100%" height="100%" minWidth={0}>
          <AreaChart data={data} margin={{ top: 8, right: 8, bottom: 0, left: -12 }}>
            <CartesianGrid stroke="var(--line)" vertical={false} />
            <XAxis dataKey="t" tickFormatter={(v: string) => formatBucket(v, interval)} tick={{ fill: "var(--muted)", fontSize: 11 }} tickLine={false} axisLine={{ stroke: "var(--line)" }} minTickGap={48} />
            <YAxis tick={{ fill: "var(--muted)", fontSize: 11 }} tickLine={false} axisLine={false} tickFormatter={(v: number) => formatCount(v)} width={48} />
            <Tooltip content={<Tip interval={interval} />} cursor={{ stroke: "var(--line-strong)" }} />
            {SERIES.map((s) => (
              <Area key={s.key} type="monotone" dataKey={s.key} stackId="1" stroke={s.color} fill={s.color} fillOpacity={0.55} strokeWidth={1.5} isAnimationActive={false} />
            ))}
          </AreaChart>
        </ResponsiveContainer>
      </div>
      <ul className="mt-2 flex flex-wrap gap-4 text-xs text-fg2">
        {SERIES.map((s) => (
          <li key={s.key} className="flex items-center gap-1.5">
            <span aria-hidden className="h-2 w-2 rounded-full" style={{ background: s.color }} />
            {s.label}
          </li>
        ))}
      </ul>
    </div>
  );
}
