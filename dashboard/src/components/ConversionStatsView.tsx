"use client";

import { formatCount, formatDateTime, formatPercent, titleCase } from "@/lib/format";
import type { ConversionStats } from "@/lib/types";
import { KpiTile } from "./KpiTile";
import { Badge, Card, CardHeader, EmptyState, Table, td, th } from "./ui";

export function formatMoney(v: number): string {
  return v.toLocaleString("en", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
}

const VERDICT_COLOR: Record<string, string> = { human: "var(--c-human)", bot: "var(--c-bot)", unresolved: "var(--c-muted)" };
const VERDICT_ORDER = ["human", "bot", "unresolved"];

/** Conversion KPIs, rate by verdict and (optionally) the per-link and bot-conversion lists. `linkName` resolves link ids to labels. */
export function ConversionStatsView({
  stats,
  loading,
  linkName,
  showLists = true,
}: {
  stats: ConversionStats | undefined;
  loading?: boolean;
  linkName?: (id: string) => string;
  showLists?: boolean;
}) {
  const t = stats?.totals;
  const rows = [...(stats?.byVerdict ?? [])].sort((a, b) => VERDICT_ORDER.indexOf(a.verdict) - VERDICT_ORDER.indexOf(b.verdict));
  const name = linkName ?? ((id: string) => id);
  const overallRate = t && t.clicks > 0 ? t.conversions / t.clicks : 0;
  return (
    <div className="space-y-6">
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <KpiTile label="Clicks" value={t ? formatCount(t.clicks) : ""} sub="in the period" loading={loading} help="Requests to the link(s) in the selected period." />
        <KpiTile
          label="Conversions"
          value={t ? formatCount(t.conversions) : ""}
          sub={t ? `${formatPercent(overallRate)} of clicks` : ""}
          loading={loading}
          help="Conversions reported by the pixel or the server postback for clicks in the period (up to 8 days after)."
        />
        <KpiTile label="Value" value={t ? formatMoney(t.value) : ""} sub="sum of reported values" loading={loading} help="Sum of the conversion values you reported. Currencies are not converted." />
        <KpiTile
          label="Bot conversions"
          value={t ? formatCount(t.botConversions) : ""}
          sub={t && t.botConversions > 0 ? "possible fraud" : "none"}
          color="var(--c-bot)"
          loading={loading}
          help="Conversions of requests whose final verdict is bot. A bot that converts is a fraud signal: review those clicks and the traffic source."
        />
      </div>

      <Card>
        <CardHeader title="Conversion rate by verdict" subtitle="Converting requests divided by clicks of the final verdict" />
        {loading && !stats ? null : rows.length === 0 ? (
          <EmptyState title="No data" description="Conversions appear once clicks with a click id convert." />
        ) : (
          <Table caption="Conversion rate by verdict">
            <thead>
              <tr>
                <th className={th}>Verdict</th>
                <th className={`${th} text-right`}>Clicks</th>
                <th className={`${th} text-right`}>Conversions</th>
                <th className={`${th} text-right`}>Rate</th>
                <th className={`${th} text-right`}>Value</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.verdict} data-testid={`verdict-${r.verdict}`}>
                  <td className={td}>
                    <Badge color={VERDICT_COLOR[r.verdict]}>{titleCase(r.verdict)}</Badge>
                  </td>
                  <td className={`${td} tnum text-right`}>{formatCount(r.clicks)}</td>
                  <td className={`${td} tnum text-right`}>{formatCount(r.conversions)}</td>
                  <td className={`${td} tnum text-right font-medium`}>{formatPercent(r.conversionRate)}</td>
                  <td className={`${td} tnum text-right`}>{formatMoney(r.value)}</td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </Card>

      {showLists && stats?.byLink && stats.byLink.length > 0 && (
        <Card>
          <CardHeader title="By link" />
          <Table caption="Conversions by link">
            <thead>
              <tr>
                <th className={th}>Link</th>
                <th className={`${th} text-right`}>Clicks</th>
                <th className={`${th} text-right`}>Conversions</th>
                <th className={`${th} text-right`}>Value</th>
                <th className={`${th} text-right`}>Bot conversions</th>
              </tr>
            </thead>
            <tbody>
              {stats.byLink.map((l) => (
                <tr key={l.linkId}>
                  <td className={`${td} font-medium`}>{name(l.linkId)}</td>
                  <td className={`${td} tnum text-right`}>{formatCount(l.clicks)}</td>
                  <td className={`${td} tnum text-right`}>{formatCount(l.conversions)}</td>
                  <td className={`${td} tnum text-right`}>{formatMoney(l.value)}</td>
                  <td className={`${td} tnum text-right`} style={l.botConversions > 0 ? { color: "var(--c-bot)" } : undefined}>
                    {formatCount(l.botConversions)}
                  </td>
                </tr>
              ))}
            </tbody>
          </Table>
        </Card>
      )}

      {showLists && (
        <Card>
          <CardHeader title="Bot conversions" subtitle="Latest 100 conversions of requests with a bot verdict" />
          {!stats || !stats.botConversionList || stats.botConversionList.length === 0 ? (
            <EmptyState title="No bot conversions" description="Good: no conversion was attributed to a bot in this period." />
          ) : (
            <Table caption="Bot conversions">
              <thead>
                <tr>
                  <th className={th}>Time</th>
                  <th className={th}>Link</th>
                  <th className={th}>Conversion</th>
                  <th className={`${th} text-right`}>Value</th>
                  <th className={th}>Source</th>
                  <th className={th}>Request</th>
                </tr>
              </thead>
              <tbody>
                {stats.botConversionList.map((c) => (
                  <tr key={`${c.requestId}-${c.conversionId}`} data-testid="bot-conversion">
                    <td className={`${td} tnum whitespace-nowrap text-fg2`}>{formatDateTime(c.ts)}</td>
                    <td className={td}>{name(c.linkId)}</td>
                    <td className={`${td} font-mono text-[13px]`}>{c.conversionId}</td>
                    <td className={`${td} tnum text-right`}>
                      {formatMoney(c.value)} {c.currency}
                    </td>
                    <td className={td}>
                      <Badge>{c.source}</Badge>
                    </td>
                    <td className={`${td} font-mono text-[12px] text-muted`}>{c.requestId}</td>
                  </tr>
                ))}
              </tbody>
            </Table>
          )}
        </Card>
      )}
    </div>
  );
}
