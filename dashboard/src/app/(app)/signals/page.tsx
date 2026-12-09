"use client";

import { Fragment, useEffect, useMemo, useState } from "react";
import { RangePicker } from "@/components/RangePicker";
import { Badge, Button, InfoTip, Card, CardHeader, Checkbox, EmptyState, ErrorState, Input, PageHeader, Select, Skeleton, Table, td, th } from "@/components/ui";
import { api, unwrap } from "@/lib/api";
import { useCatalog } from "@/lib/catalog";
import { formatCount, formatPercent, formatPoints } from "@/lib/format";
import { actionColor, actionLabel } from "@/lib/palette";
import { presetRange, type TimeRange } from "@/lib/ranges";
import { LAYER_INFO, layerTitle, signalLabel } from "@/lib/signals";
import { PHASES, buildRows, totalFinals, type PhaseFilter } from "@/lib/signalStats";
import { useAsync, useDebounced } from "@/lib/useAsync";

const LAYERS = [1, 2, 3, 4, 5, 6, 7, 8];

export default function SignalsPage() {
  const [range, setRange] = useState<TimeRange>(() => presetRange("7d"));
  const [layer, setLayer] = useState<number | "all">("all");
  const [phase, setPhase] = useState<PhaseFilter>("all");
  const [query, setQuery] = useState("");
  const [silent, setSilent] = useState(false);
  const [open, setOpen] = useState<string | null>(null);
  const q = useDebounced(query, 200);
  const catalog = useCatalog();
  const state = useAsync(() => unwrap(api.GET("/analytics/signals", { params: { query: { from: range.from, to: range.to } } })), [range.from, range.to]);

  useEffect(() => {
    const h = decodeURIComponent(window.location.hash.slice(1));
    if (h) setOpen(h);
  }, []);

  const stats = state.data;
  const rows = useMemo(() => buildRows(stats ?? [], catalog.defs, { layer, phase, query: q, includeSilent: silent }), [stats, catalog.defs, layer, phase, q, silent]);
  const finals = stats ? totalFinals(stats) : 0;
  const maxRate = Math.max(0.0001, ...rows.map((r) => r.rate));

  return (
    <>
      <PageHeader
        title="Signals"
        description="How often each detection signal fires, so you can tune weights. Rates are the share of final verdicts that contained the signal."
        actions={
          <RangePicker value={range} onChange={setRange} />
        }
      />
      <Card>
        <CardHeader
          title="Signal hit rate"
          subtitle={stats ? `${formatCount(finals)} final verdicts in range` : undefined}
          actions={
            <div className="flex flex-wrap items-center gap-2">
              <div className="w-48">
                <Select aria-label="Layer" value={String(layer)} onChange={(e) => setLayer(e.target.value === "all" ? "all" : Number(e.target.value))} className="h-8 text-[13px]">
                  <option value="all">All layers</option>
                  {LAYERS.map((l) => (
                    <option key={l} value={l}>
                      {layerTitle(l)}
                    </option>
                  ))}
                </Select>
              </div>
              <div className="w-44">
                <Select aria-label="Phase" value={phase} onChange={(e) => setPhase(e.target.value as PhaseFilter)} className="h-8 text-[13px]">
                  <option value="all">All phases</option>
                  {PHASES.map((p) => (
                    <option key={p.value} value={p.value}>
                      {p.label} phase only
                    </option>
                  ))}
                </Select>
              </div>
              <div className="w-52">
                <Input aria-label="Search signals" placeholder="Search signals" value={query} onChange={(e) => setQuery(e.target.value)} className="h-8 text-[13px]" />
              </div>
              <Checkbox label="Include silent" checked={silent} onChange={(e) => setSilent(e.target.checked)} />
            </div>
          }
        />
        {state.error && !stats ? (
          <ErrorState message={state.error} onRetry={state.reload} />
        ) : state.loading && !stats ? (
          <div className="space-y-2 p-5">
            {Array.from({ length: 6 }, (_, i) => (
              <Skeleton key={i} className="h-9 w-full" />
            ))}
          </div>
        ) : rows.length === 0 ? (
          <EmptyState title="No signals match" description={stats && stats.length === 0 ? "No signal fired in this period." : "Try another layer, phase or search."} />
        ) : (
          <Table caption="Signal hit rates">
            <thead>
              <tr>
                <th className={th}>Signal</th>
                <th className={th}>Layer</th>
                <th className={th} style={{ width: "30%" }}>
                  <span className="inline-flex items-center gap-1.5">
                    Hit rate
                    <InfoTip label="hit rate">
                      Share of final verdicts that contained the signal. Approximate for phase filters: per-phase totals are not reported, so the denominator is derived from the unfiltered numbers.
                    </InfoTip>
                  </span>
                </th>
                <th className={`${th} text-right`}>Hits</th>
                <th className={`${th} text-right`}>Avg points</th>
                <th className={th}>Verdicts</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => {
                const isOpen = open === r.id;
                const total = Object.values(r.byAction).reduce((a, b) => a + b, 0);
                return (
                  <Fragment key={r.id}>
                    <tr id={r.id} data-testid="signal-row" className="hover:bg-surface2/60">
                      <td className={td}>
                        <button
                          type="button"
                          aria-expanded={isOpen}
                          aria-controls={`desc-${r.id}`}
                          onClick={() => setOpen(isOpen ? null : r.id)}
                          className="text-left"
                        >
                          <span className="block font-medium text-fg hover:underline">{signalLabel(r.id)}</span>
                          <span className="block font-mono text-[11px] text-muted">{r.id}</span>
                        </button>
                      </td>
                      <td className={td}>
                        <Badge>L{r.layer}</Badge>
                      </td>
                      <td className={td}>
                        <div className="flex items-center gap-3">
                          <span className="h-2 flex-1 overflow-hidden rounded-full bg-surface2" aria-hidden>
                            <span className="block h-full rounded-full" style={{ width: `${(r.rate / maxRate) * 100}%`, background: "var(--accent)" }} />
                          </span>
                          <span className="tnum w-14 text-right" data-testid="signal-rate">
                            {formatPercent(r.rate)}
                          </span>
                        </div>
                      </td>
                      <td className={`${td} tnum text-right`}>{formatCount(r.hits)}</td>
                      <td className={`${td} tnum text-right`} style={{ color: r.avgPoints > 0 ? "var(--c-bot)" : r.avgPoints < 0 ? "var(--c-human)" : undefined }}>
                        {formatPoints(r.avgPoints)}
                      </td>
                      <td className={td}>
                        {total === 0 ? (
                          <span className="text-muted">—</span>
                        ) : (
                          <span className="flex h-2 w-28 overflow-hidden rounded-full bg-surface2" role="img" aria-label={Object.entries(r.byAction).map(([a, n]) => `${actionLabel(a)} ${n}`).join(", ")}>
                            {Object.entries(r.byAction).map(([a, n]) => (
                              <span key={a} style={{ width: `${(n / total) * 100}%`, background: actionColor(a) }} />
                            ))}
                          </span>
                        )}
                      </td>
                    </tr>
                    {isOpen && (
                      <tr id={`desc-${r.id}`}>
                        <td colSpan={6} className="border-b border-line bg-surface2 px-5 py-4">
                          <div className="grid gap-4 text-sm md:grid-cols-[1fr_auto]">
                            <div className="space-y-1">
                              <p className="text-fg">{r.def?.description ?? "This signal is not in the catalogue loaded by the dashboard."}</p>
                              <p className="text-xs text-muted">{layerTitle(r.layer)}: {LAYER_INFO[r.layer]?.description}</p>
                              <p className="text-xs text-muted">
                                To tune it, open a link and use <em>Advanced: signal overrides</em> to change its weight or disable it for that link.
                              </p>
                            </div>
                            <dl className="grid grid-cols-[auto_auto] gap-x-4 gap-y-1 text-xs">
                              <dt className="text-muted">Default weight</dt>
                              <dd className="tnum text-right text-fg">{r.def?.defaultWeight ?? "n/a"}</dd>
                              <dt className="text-muted">Veto</dt>
                              <dd className="text-right text-fg">{r.def ? (r.def.veto === "none" ? "None" : r.def.veto === "bot" ? "Bot" : "Human") : "n/a"}</dd>
                              <dt className="text-muted">Category</dt>
                              <dd className="text-right text-fg">{r.def?.category || "n/a"}</dd>
                              {PHASES.map((p) => (
                                <Fragment key={p.value}>
                                  <dt className="text-muted">{p.label} hits</dt>
                                  <dd className="tnum text-right text-fg" data-testid={`phase-hits-${p.value}`}>
                                    {formatCount(r.byPhase[p.value] ?? 0)}
                                  </dd>
                                </Fragment>
                              ))}
                            </dl>
                          </div>
                          <div className="mt-3">
                            <Button size="sm" variant="ghost" onClick={() => setOpen(null)}>
                              Close
                            </Button>
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </Table>
        )}
      </Card>
    </>
  );
}
