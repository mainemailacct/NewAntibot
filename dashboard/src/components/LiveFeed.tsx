"use client";

import { useEffect, useRef, useState } from "react";
import { countryName, formatRisk, formatTime } from "@/lib/format";
import { hasTwoPhases, mergeFeed, parseDecision } from "@/lib/liveFeed";
import { topReason } from "@/lib/signals";
import type { DecisionLogEntry } from "@/lib/types";
import { ActionBadge, CategoryBadge } from "./ActionBadge";
import { Badge, Button, Card, CardHeader, EmptyState, cx } from "./ui";

type Status = "connecting" | "live" | "reconnecting";

/** Live threat feed over SSE (`/api/stream/decisions`), newest first, pausable. */
export function LiveFeed({ maxHeight = 420 }: { maxHeight?: number }) {
  const [items, setItems] = useState<DecisionLogEntry[]>([]);
  const [status, setStatus] = useState<Status>("connecting");
  const [paused, setPaused] = useState(false);
  const [buffered, setBuffered] = useState(0);
  const pausedRef = useRef(false);
  const bufferRef = useRef<DecisionLogEntry[]>([]);

  useEffect(() => {
    const es = new EventSource("/api/stream/decisions");
    es.onopen = () => setStatus("live");
    es.onerror = () => setStatus(es.readyState === EventSource.CLOSED ? "reconnecting" : "reconnecting");
    es.addEventListener("decision", (ev) => {
      const e = parseDecision((ev as MessageEvent<string>).data);
      if (!e) return;
      setStatus("live");
      if (pausedRef.current) {
        bufferRef.current.push(e);
        setBuffered(bufferRef.current.length);
      } else {
        setItems((cur) => mergeFeed(cur, [e]));
      }
    });
    return () => es.close();
  }, []);

  function togglePause() {
    if (pausedRef.current) {
      const pending = bufferRef.current;
      bufferRef.current = [];
      setBuffered(0);
      setItems((cur) => mergeFeed(cur, pending));
    }
    pausedRef.current = !pausedRef.current;
    setPaused(pausedRef.current);
  }

  const dot = status === "live" ? "var(--c-human)" : "var(--c-challenged)";

  return (
    <Card aria-label="Live threat feed">
      <CardHeader
        title="Live threat feed"
        subtitle={
          <span className="inline-flex items-center gap-1.5" role="status">
            <span aria-hidden className={cx("h-2 w-2 rounded-full", status === "live" && !paused && "animate-pulse")} style={{ background: paused ? "var(--c-muted)" : dot }} />
            {paused ? `Paused${buffered ? `, ${buffered} new waiting` : ""}` : status === "live" ? "Connected, newest first" : status === "connecting" ? "Connecting" : "Reconnecting"}
          </span>
        }
        actions={
          <Button size="sm" onClick={togglePause} aria-pressed={paused}>
            {paused ? "Resume" : "Pause"}
          </Button>
        }
      />
      <div className="overflow-y-auto" style={{ maxHeight }}>
        {items.length === 0 ? (
          <EmptyState title="Waiting for traffic" description="New decisions stream in here as visitors hit your links." />
        ) : (
          <ul aria-live="off" data-testid="feed-list">
            {items.map((e) => (
              <li key={e.event_id} className="feed-in grid grid-cols-[4.5rem_14rem_9.5rem_1fr] items-center gap-3 border-b border-line px-5 py-2 text-sm last:border-b-0 max-lg:grid-cols-[4.5rem_14rem_1fr]" data-testid="feed-item" data-request-id={e.request_id}>
                <span className="tnum text-xs text-muted">{formatTime(e.ts)}</span>
                <PhaseCell e={e} />
                <span className="max-lg:hidden">
                  <CategoryBadge category={e.category} />
                </span>
                <span className="min-w-0 truncate text-fg2">
                  <span className="font-medium text-fg">/{e.slug ?? e.link_id.slice(0, 8)}</span>
                  <span className="text-muted"> from </span>
                  {e.country ? countryName(e.country) : "unknown country"}
                  <span className="text-muted"> | risk </span>
                  <span className="tnum">{formatRisk(e.risk)}</span>
                  <span className="text-muted"> | </span>
                  {topReason(e)}
                </span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </Card>
  );
}

/** One badge for a request answered in a single phase, "phase 1 -> sensor result" for a two-phase request. */
function PhaseCell({ e }: { e: DecisionLogEntry }) {
  if (hasTwoPhases(e) && e.request_action !== undefined) {
    return (
      <span className="inline-flex items-center gap-1.5" data-testid="feed-phases">
        <ActionBadge action={e.request_action} />
        <span aria-label="then, after the sensor check" className="text-muted">
          &rarr;
        </span>
        <ActionBadge action={e.action} outcome={e.outcome} />
      </span>
    );
  }
  if (e.outcome === "sensor") {
    return (
      <span className="inline-flex items-center gap-1.5" data-testid="feed-phases">
        <ActionBadge action={e.action} outcome={e.outcome} />
        <Badge color="var(--c-muted)">Sensor pending</Badge>
      </span>
    );
  }
  return <ActionBadge action={e.action} outcome={e.outcome} />;
}
