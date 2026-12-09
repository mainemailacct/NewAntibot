"use client";

import { Fragment, useCallback, useEffect, useState } from "react";
import { api, errorMessage, unwrap } from "@/lib/api";
import { countryName, formatDateTime, formatPoints, formatRisk, titleCase } from "@/lib/format";
import { useCatalog } from "@/lib/catalog";
import { canWrite, useSession } from "@/lib/session";
import { topReason } from "@/lib/signals";
import type { DecisionAction, DecisionLogEntry } from "@/lib/types";
import { ActionBadge, CategoryBadge } from "./ActionBadge";
import { DecisionWhy } from "./DecisionWhy";
import { Badge, Button, Card, CardHeader, EmptyState, ErrorState, Select, Skeleton, Table, td, th } from "./ui";

const ACTIONS: DecisionAction[] = ["ALLOW", "CHALLENGE", "BLOCK", "DECEIVE", "WHITELIST"];

const PHASE_LABEL: Record<string, string> = { request: "Request", sensor: "Sensor", challenge: "Challenge", beacon: "Beacon", honeypot: "Honeypot" };

/** One chip per event of the request (request / sensor / challenge / beacon / honeypot), in time order. */
export function PhaseChips({ entry }: { entry: DecisionLogEntry }) {
  const phases = entry.phases ?? [{ event_id: entry.event_id, event_type: entry.event_type, phase: entry.phase ?? "request", outcome: entry.outcome }];
  return (
    <ul className="flex flex-wrap gap-1" aria-label="Phases of this request" data-testid="phase-chips">
      {phases.map((p) => {
        const name = p.event_type === "honeypot" ? "honeypot" : p.event_type === "behavior" ? "beacon" : (p.phase ?? "request");
        return (
          <li key={p.event_id}>
            <Badge>{PHASE_LABEL[name] ?? name}</Badge>
          </li>
        );
      })}
    </ul>
  );
}

/** Secondary facts of a request: device key id, server-side PoW time and the ML model adjustment. */
export function RowFacts({ entry }: { entry: DecisionLogEntry }) {
  const parts: string[] = [];
  if (entry.kid) parts.push(`kid ${entry.kid.slice(0, 8)}`);
  if (entry.pow_ms) parts.push(`PoW ${entry.pow_ms} ms`);
  if (entry.model_version || entry.model_log_odds) {
    const applied = entry.model_applied === true || entry.model_applied === 1;
    parts.push(`model ${formatPoints(entry.model_log_odds ?? 0)}${applied ? "" : " (shadow)"}`);
  }
  if (parts.length === 0) return null;
  return (
    <span className="tnum block truncate text-[11px] text-muted" data-testid="row-facts" title={parts.join(" · ")}>
      {parts.join(" · ")}
    </span>
  );
}

/** Decision log for one link with an expandable "Why?" explanation per row. */
export function DecisionLog({ linkId }: { linkId: string }) {
  const [action, setAction] = useState<DecisionAction | "">("");
  const [items, setItems] = useState<DecisionLogEntry[]>([]);
  const [cursor, setCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const { byId } = useCatalog();
  const { role } = useSession();

  const load = useCallback(
    async (after: string | null, replace: boolean) => {
      setLoading(true);
      setError(null);
      try {
        const page = await unwrap(
          api.GET("/analytics/decisions", { params: { query: { linkId, limit: 25, ...(action ? { action } : {}), ...(after ? { cursor: after } : {}) } } }),
        );
        setItems((prev) => (replace ? page.items : [...prev, ...page.items]));
        setCursor(page.nextCursor);
      } catch (e) {
        setError(errorMessage(e));
      } finally {
        setLoading(false);
      }
    },
    [linkId, action],
  );

  useEffect(() => {
    setOpen(null);
    void load(null, true);
  }, [load]);

  return (
    <Card>
      <CardHeader
        title="Decision log"
        subtitle="Every classification with the signals behind it"
        actions={
          <div className="w-40">
          <Select aria-label="Filter by action" value={action} onChange={(e) => setAction(e.target.value as DecisionAction | "")} className="h-8 text-[13px]">
            <option value="">All actions</option>
            {ACTIONS.map((a) => (
              <option key={a} value={a}>
                {titleCase(a.toLowerCase())}
              </option>
            ))}
          </Select>
          </div>
        }
      />
      {error && items.length === 0 ? (
        <ErrorState message={error} onRetry={() => void load(null, true)} />
      ) : loading && items.length === 0 ? (
        <div className="space-y-2 p-5">
          {Array.from({ length: 5 }, (_, i) => (
            <Skeleton key={i} className="h-9 w-full" />
          ))}
        </div>
      ) : items.length === 0 ? (
        <EmptyState title="No decisions yet" description="Decisions appear here as soon as the link receives traffic." />
      ) : (
        <>
          <Table caption="Decision log">
            <thead>
              <tr>
                <th className={th}>Time</th>
                <th className={th}>Action</th>
                <th className={th}>Category</th>
                <th className={th}>Risk</th>
                <th className={th}>Country</th>
                <th className={th}>Phases</th>
                <th className={th}>Top reason</th>
                <th className={th}>
                  <span className="sr-only">Explain</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {items.map((e) => {
                const isOpen = open === e.event_id;
                return (
                  <Fragment key={e.event_id}>
                    <tr className="hover:bg-surface2/60">
                      <td className={`${td} tnum whitespace-nowrap text-fg2`}>{formatDateTime(e.ts)}</td>
                      <td className={td}>
                        <span className="inline-flex items-center gap-1.5">
                          {e.request_action !== undefined && e.request_action !== e.action && (
                            <>
                              <ActionBadge action={e.request_action} />
                              <span aria-label="then" className="text-muted">
                                &rarr;
                              </span>
                            </>
                          )}
                          <ActionBadge action={e.action} outcome={e.outcome} />
                          {e.outcome === "sensor" && e.sensor_event_id === undefined && <Badge color="var(--c-muted)">No sensor result</Badge>}
                        </span>
                      </td>
                      <td className={td}>
                        <CategoryBadge category={e.category} />
                      </td>
                      <td className={`${td} tnum`}>{formatRisk(e.risk)}</td>
                      <td className={`${td} text-fg2`}>{e.country ? countryName(e.country) : "Unknown"}</td>
                      <td className={td}>
                        <PhaseChips entry={e} />
                      </td>
                      <td className={`${td} max-w-[16rem] text-fg2`}>
                        <span className="block truncate">{topReason(e)}</span>
                        <RowFacts entry={e} />
                      </td>
                      <td className={`${td} text-right`}>
                        <Button size="sm" variant="ghost" aria-expanded={isOpen} aria-controls={`why-${e.event_id}`} onClick={() => setOpen(isOpen ? null : e.event_id)}>
                          Why?
                        </Button>
                      </td>
                    </tr>
                    {isOpen && (
                      <tr id={`why-${e.event_id}`}>
                        <td colSpan={8} className="border-b border-line p-0">
                          <DecisionWhy entry={e} catalog={byId} canLabel={canWrite(role)} />
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </Table>
          {cursor && (
            <div className="flex justify-center border-t border-line p-3">
              <Button size="sm" disabled={loading} onClick={() => void load(cursor, false)}>
                {loading ? "Loading" : "Load more"}
              </Button>
            </div>
          )}
        </>
      )}
    </Card>
  );
}
