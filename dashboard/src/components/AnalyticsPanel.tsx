"use client";

import { useMemo } from "react";
import { api, unwrap } from "@/lib/api";
import { formatCount, formatPercent, share } from "@/lib/format";
import { BOT, CHALLENGED, HUMAN } from "@/lib/palette";
import { intervalFor, type TimeRange } from "@/lib/ranges";
import type { Overview } from "@/lib/types";
import { useAsync } from "@/lib/useAsync";
import { BotCategoryBars, BreakdownTable } from "./Breakdowns";
import { ExportButtons } from "./ExportButtons";
import { KpiTile } from "./KpiTile";
import { TimeseriesChart } from "./TimeseriesChart";
import { Card, CardHeader, ErrorState, Skeleton } from "./ui";

/** Milestone 3 tiles: challenge pass rate, honeypot and canary hits, click quality (hidden without beacons). */
export function M3Kpis({ overview, loading }: { overview: Overview | undefined; loading?: boolean }) {
  const t = overview?.totals;
  const q = overview?.totals.clickQuality ?? null;
  const served = t?.challengeServed ?? 0;
  const passed = t?.challengePassed ?? 0;
  const rate = t?.challengePassRate;
  return (
    <div className="space-y-3" data-testid="m3-kpis">
      <div className={q || loading ? "grid grid-cols-2 gap-3 lg:grid-cols-4" : "grid grid-cols-2 gap-3 lg:grid-cols-3"}>
        <KpiTile
          label="Challenge pass rate"
          value={t ? (rate === undefined ? "n/a" : served === 0 ? "n/a" : formatPercent(rate)) : ""}
          sub={t ? (served > 0 ? `${formatCount(passed)} passed of ${formatCount(served)} served` : "no challenge page served") : ""}
          color={CHALLENGED}
          help="Visitors who passed the proof-of-work or puzzle divided by those served the challenge page. Abandoned pages count against it. A low rate means bots fail, or real visitors give up: check the bits setting."
          loading={loading}
        />
        <KpiTile
          label="Honeypot hits"
          value={t ? formatCount(t.honeypotHits ?? 0) : ""}
          sub="hidden links requested"
          color="var(--c-deceive)"
          help="Requests to the hidden honeypot links in the sensor and challenge pages. Humans never see or follow them; the device is flagged as a bot."
          loading={loading}
        />
        <KpiTile
          label="Canary hits"
          value={t ? formatCount(t.canaryHits ?? 0) : ""}
          sub="canary link clicks"
          color="var(--c-deceive)"
          help="Clicks on canary links, which you hide on your own site. Every click is treated as a bot."
          loading={loading}
        />
        {q && (
          <KpiTile
            label="Click quality"
            value={q.mean.toFixed(0)}
            sub={`median ${q.p50.toFixed(0)} · p90 ${q.p90.toFixed(0)} · ${formatCount(q.beacons)} beacons`}
            color={HUMAN}
            help="Average behaviour score of the landing-page beacon for requests with a human verdict. Higher means more natural interaction on the page. Only available for links with the beacon on."
            loading={loading}
          />
        )}
      </div>
      {q && q.buckets.length > 0 && (
        <Card>
          <CardHeader title="Click quality distribution" subtitle="Beacon behaviour score of human-verdict clicks" />
          <ul className="space-y-1.5 p-5" aria-label="Click quality buckets" data-testid="click-quality-buckets">
            {(() => {
              const max = Math.max(1, ...q.buckets.map((b) => b.count));
              return q.buckets.map((b) => (
                <li key={b.from} className="grid grid-cols-[6rem_1fr_3.5rem] items-center gap-3 text-sm">
                  <span className="tnum text-fg2">{b.to === null ? `${b.from}+` : `${b.from} to ${b.to}`}</span>
                  <span className="h-2 overflow-hidden rounded-full bg-surface2" aria-hidden>
                    <span className="block h-full rounded-full" style={{ width: `${(b.count / max) * 100}%`, background: "var(--c-human)" }} />
                  </span>
                  <span className="tnum text-right text-fg">{formatCount(b.count)}</span>
                </li>
              ));
            })()}
          </ul>
        </Card>
      )}
    </div>
  );
}

/** KPI tiles, time series and breakdowns for a time range, optionally scoped to one link. */
export function AnalyticsPanel({ range, linkId, compact }: { range: TimeRange; linkId?: string; compact?: boolean }) {
  const interval = useMemo(() => intervalFor(range.from, range.to), [range.from, range.to]);
  const state = useAsync(async () => {
    const q = { from: range.from, to: range.to, ...(linkId ? { linkId } : {}) };
    const bd = (dimension: "country" | "device_type" | "os" | "browser") =>
      unwrap(api.GET("/analytics/breakdown", { params: { query: { dimension, ...q } } }));
    const [overview, series, country, device, os, browser] = await Promise.all([
      unwrap(api.GET("/analytics/overview", { params: { query: q } })),
      unwrap(api.GET("/analytics/timeseries", { params: { query: { ...q, interval } } })),
      bd("country"),
      bd("device_type"),
      bd("os"),
      bd("browser"),
    ]);
    return { overview, series: series.items, country: country.items, device: device.items, os: os.items, browser: browser.items };
  }, [range.from, range.to, linkId, interval]);

  const d = state.data;
  const loading = state.loading && !d;
  const t = d?.overview.totals;
  const botsTotal = t?.bots ?? 0;
  const passed = t?.challengedPassed;

  if (state.error && !d) return <Card><ErrorState message={state.error} onRetry={state.reload} /></Card>;

  return (
    <div className="space-y-6">
      <div className="flex justify-end">
        <ExportButtons range={range} linkId={linkId} />
      </div>
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
        <KpiTile
          label="Clicks"
          value={t ? formatCount(t.clicks) : ""}
          sub={t ? `${formatCount(t.verifiedAgents)} verified crawlers · ${formatCount(t.whitelisted)} whitelisted` : ""}
          help="Visits to your links: one per request, counted when the request is received. Passing a challenge or the sensor is not an extra click."
          loading={loading}
        />
        <KpiTile
          label="Human verified"
          value={t ? formatCount(t.human) : ""}
          sub={t ? `${formatPercent(d ? d.overview.humanRate : 0)} of clicks` : ""}
          color={HUMAN}
          help="Requests whose final verdict is human: allowed or whitelisted visitors plus those who passed the sensor or a challenge."
          loading={loading}
        />
        <KpiTile
          label="Bots"
          value={t ? formatCount(botsTotal) : ""}
          sub={t ? `${formatPercent(share(botsTotal, t.clicks))} of clicks` : ""}
          color={BOT}
          help="Requests whose final verdict is a bot (blocked or deceived). Verified crawlers are not counted."
          loading={loading}
        />
        <KpiTile
          label="Challenged"
          value={t ? formatCount(t.challenged) : ""}
          sub={t ? (passed !== undefined ? `${formatCount(passed)} passed challenge` : "") : ""}
          color={CHALLENGED}
          help="Requests the first analysis found ambiguous and sent to a challenge. Routine sensor checks of low-risk visitors are not counted here."
          loading={loading}
        />
        <KpiTile
          label="Unresolved"
          value={t ? formatCount(t.unresolved) : ""}
          sub={t ? `of ${formatCount(t.sensorChecked)} sensor-checked` : ""}
          color="var(--c-muted)"
          help="Visitors served the sensor page who never reported back within 60 seconds: no JavaScript, abandoned, or a non-browser client. Counted neither human nor bot."
          loading={loading}
        />
      </div>

      <M3Kpis overview={d?.overview} loading={loading} />

      <Card>
        <CardHeader title="Traffic over time" subtitle={`Stacked by classification, per ${interval}`} />
        <div className="p-5">
          {loading ? <Skeleton className="h-[260px] w-full" /> : d && d.series.length === 0 ? <p className="py-16 text-center text-sm text-muted">No traffic in this period.</p> : <TimeseriesChart points={d?.series ?? []} interval={interval} />}
        </div>
      </Card>

      <div className={compact ? "grid gap-6 lg:grid-cols-2" : "grid gap-6 lg:grid-cols-2"}>
        <Card>
          <CardHeader title="Bots by category" subtitle="Final verdict, after the sensor check" />
          <div className="p-5">{loading ? <Skeleton className="h-52 w-full" /> : <BotCategoryBars data={d?.overview.botsByCategory ?? {}} />}</div>
        </Card>
        <Card>
          <CardHeader title="Top countries" subtitle="Human and bot clicks" />
          <div className="px-5 py-2">{loading ? <Skeleton className="my-3 h-48 w-full" /> : <BreakdownTable rows={d?.country ?? []} dimension="country" />}</div>
        </Card>
      </div>

      <div className="grid gap-6 lg:grid-cols-3">
        {(
          [
            ["Devices", d?.device],
            ["Operating systems", d?.os],
            ["Browsers", d?.browser],
          ] as const
        ).map(([title, rows]) => (
          <Card key={title}>
            <CardHeader title={title} />
            <div className="px-5 py-2">{loading ? <Skeleton className="my-3 h-32 w-full" /> : <BreakdownTable rows={rows ?? []} dimension="plain" limit={6} />}</div>
          </Card>
        ))}
      </div>
    </div>
  );
}
