"use client";

import { useState } from "react";
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { CopyButton } from "@/components/CopyButton";
import { KpiTile } from "@/components/KpiTile";
import { RangePicker } from "@/components/RangePicker";
import { Card, CardHeader, EmptyState, ErrorState, PageHeader, Skeleton, Table, td, th } from "@/components/ui";
import { api, unwrap } from "@/lib/api";
import { formatBucket, intervalFor, presetRange, type TimeRange } from "@/lib/ranges";
import { formatCount } from "@/lib/format";
import { FLAG_INFO, LOGIN_RISK_NOTES, flagLabel, loginRiskSnippet, rateText } from "@/lib/loginRisk";
import { useAsync } from "@/lib/useAsync";

export default function CredentialAbusePage() {
  const [range, setRange] = useState<TimeRange>(() => presetRange("7d"));
  const state = useAsync(() => unwrap(api.GET("/analytics/login-risk", { params: { query: { from: range.from, to: range.to } } })), [range.from, range.to]);
  const d = state.data;
  const t = d?.totals;
  const loading = state.loading && !d;
  const interval = intervalFor(range.from, range.to);
  const apiBase = typeof window === "undefined" ? "https://api.example.com" : window.location.origin.replace(/\/$/, "");
  const snippet = loginRiskSnippet(apiBase);
  const flags = [...(d?.flags ?? [])].sort((a, b) => b.count - a.count);
  const maxFlag = Math.max(1, ...flags.map((f) => f.count));
  const empty = !!d && d.totals.attempts === 0;

  return (
    <>
      <PageHeader
        title="Credential abuse"
        description="Login attempts of your own site scored through the login-risk API: credential stuffing, password spray and velocity."
        actions={<RangePicker value={range} onChange={setRange} />}
      />
      {state.error && !d ? (
        <Card>
          <ErrorState message={state.error} onRetry={state.reload} />
        </Card>
      ) : (
        <div className="space-y-6">
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
            <KpiTile label="Attempts" value={t ? formatCount(t.attempts) : ""} sub="scored logins" loading={loading} help="Login events sent to POST /v1/risk/login in the period." />
            <KpiTile label="Failures" value={t ? formatCount(t.failures) : ""} sub={t ? `${rateText(t.failures, t.attempts)} of attempts` : ""} loading={loading} help="Attempts that ended in a failed login." />
            <KpiTile label="Successes" value={t ? formatCount(t.successes) : ""} sub={t ? `${rateText(t.successes, t.attempts)} of attempts` : ""} loading={loading} help="Attempts that ended in a successful login." />
            <KpiTile label="Challenged" value={t ? formatCount(t.challenged) : ""} sub="action: challenge" color="var(--c-challenged)" loading={loading} help="Attempts for which the API answered challenge." />
            <KpiTile label="Blocked" value={t ? formatCount(t.blocked) : ""} sub="action: block" color="var(--c-bot)" loading={loading} help="Attempts for which the API answered block." />
          </div>

          <Card>
            <CardHeader title="Attempts over time" subtitle="Attempts, failures and blocked logins" />
            <div className="p-5">
              {loading ? (
                <Skeleton className="h-[240px] w-full" />
              ) : empty || !d || d.series.length === 0 ? (
                <p className="py-16 text-center text-sm text-muted">No login attempts were scored in this period. See below how to send them.</p>
              ) : (
                <div role="img" aria-label={`Time series of login attempts, failures and blocked logins, ${d.series.length} data points.`} style={{ height: 240 }}>
                  <ResponsiveContainer width="100%" height="100%" minWidth={0}>
                    <AreaChart data={d.series} margin={{ top: 8, right: 8, bottom: 0, left: -12 }}>
                      <CartesianGrid stroke="var(--line)" vertical={false} />
                      <XAxis dataKey="ts" tickFormatter={(v: string) => formatBucket(v, interval)} tick={{ fill: "var(--muted)", fontSize: 11 }} tickLine={false} axisLine={{ stroke: "var(--line)" }} minTickGap={48} />
                      <YAxis tick={{ fill: "var(--muted)", fontSize: 11 }} tickLine={false} axisLine={false} tickFormatter={(v: number) => formatCount(v)} width={48} />
                      <Tooltip contentStyle={{ background: "var(--surface)", border: "1px solid var(--line)", borderRadius: 6, fontSize: 12 }} labelFormatter={(v) => formatBucket(String(v), interval)} />
                      <Area type="monotone" dataKey="attempts" name="Attempts" stroke="var(--accent)" fill="var(--accent)" fillOpacity={0.18} strokeWidth={1.5} isAnimationActive={false} />
                      <Area type="monotone" dataKey="failures" name="Failures" stroke="var(--c-challenged)" fill="var(--c-challenged)" fillOpacity={0.25} strokeWidth={1.5} isAnimationActive={false} />
                      <Area type="monotone" dataKey="blocked" name="Blocked" stroke="var(--c-bot)" fill="var(--c-bot)" fillOpacity={0.35} strokeWidth={1.5} isAnimationActive={false} />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              )}
              {!loading && !empty && (
                <ul className="mt-2 flex flex-wrap gap-4 text-xs text-fg2">
                  {[
                    ["Attempts", "var(--accent)"],
                    ["Failures", "var(--c-challenged)"],
                    ["Blocked", "var(--c-bot)"],
                  ].map(([l, c]) => (
                    <li key={l} className="flex items-center gap-1.5">
                      <span aria-hidden className="h-2 w-2 rounded-full" style={{ background: c }} />
                      {l}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </Card>

          <Card>
            <CardHeader title="Top flags" subtitle="Why attempts were scored as risky" />
            {loading ? (
              <div className="p-5">
                <Skeleton className="h-24 w-full" />
              </div>
            ) : flags.length === 0 ? (
              <EmptyState title="No flags raised" description="Stuffing, spray, velocity and new-device flags appear here when attempts trigger them." />
            ) : (
              <Table caption="Top login-risk flags">
                <thead>
                  <tr>
                    <th className={th}>Flag</th>
                    <th className={th}>Meaning</th>
                    <th className={th} style={{ width: "25%" }}>
                      Count
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {flags.map((f) => (
                    <tr key={f.flag} data-testid="flag-row">
                      <td className={`${td} font-medium`}>{flagLabel(f.flag)}</td>
                      <td className={`${td} text-fg2`}>{FLAG_INFO[f.flag]?.help ?? ""}</td>
                      <td className={td}>
                        <div className="flex items-center gap-3">
                          <span className="h-2 flex-1 overflow-hidden rounded-full bg-surface2" aria-hidden>
                            <span className="block h-full rounded-full" style={{ width: `${(f.count / maxFlag) * 100}%`, background: "var(--c-bot)" }} />
                          </span>
                          <span className="tnum w-12 text-right">{formatCount(f.count)}</span>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )}
          </Card>

          <Card aria-label="Integration">
            <CardHeader title="Call the login-risk API" subtitle="Add one request to your login handler" actions={<CopyButton text={snippet} label="Copy example" />} />
            <div className="space-y-3 p-5">
              <pre className="overflow-x-auto rounded-md bg-surface2 p-4 font-mono text-[12.5px] leading-relaxed text-fg" data-testid="login-snippet">
                {snippet}
              </pre>
              <ul className="list-disc space-y-1 pl-5 text-sm text-fg2">
                {LOGIN_RISK_NOTES.map((n) => (
                  <li key={n}>{n}</li>
                ))}
              </ul>
            </div>
          </Card>
        </div>
      )}
    </>
  );
}
