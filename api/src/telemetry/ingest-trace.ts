import { propagation, ROOT_CONTEXT, SpanKind, SpanStatusCode, trace } from "@opentelemetry/api";

/** The slice of a NATS message the tracer needs. */
export interface TracedMsg {
  headers?: { get(key: string): string } | undefined;
}

const tracer = trace.getTracer("antibot/ingest");

/**
 * Links ingest to the edge: every message that carries a W3C `traceparent` header (stamped by the edge for
 * sampled decisions) gets an `ingest.event` span, child of the edge `decision` span, with a nested
 * `clickhouse.insert` span covering the batch insert. Messages without the header cost one header lookup;
 * with no SDK registered `@opentelemetry/api` is a no-op, so the untraced path is free of side effects.
 */
export function traceBatch(msgs: TracedMsg[], startMs: number, endMs: number, table: string, failed: Set<number>): void {
  msgs.forEach((m, i) => {
    const tp = m.headers?.get("traceparent");
    if (!tp) return;
    const parent = propagation.extract(ROOT_CONTEXT, { traceparent: tp } as Record<string, string>, { get: (c, k) => c[k], keys: (c) => Object.keys(c) });
    const span = tracer.startSpan(
      "ingest.event",
      { kind: SpanKind.CONSUMER, startTime: startMs, attributes: { "messaging.system": "nats", "ab.ingest.batch_size": msgs.length } },
      parent,
    );
    const ctx = trace.setSpan(parent, span);
    const ins = tracer.startSpan("clickhouse.insert", { startTime: startMs, attributes: { "db.system": "clickhouse", "db.collection.name": table } }, ctx);
    if (failed.has(i)) {
      ins.setStatus({ code: SpanStatusCode.ERROR, message: "not inserted" });
      span.setStatus({ code: SpanStatusCode.ERROR, message: "not inserted" });
    }
    ins.end(endMs);
    span.end(endMs);
  });
}
