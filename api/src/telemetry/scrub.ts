import type { ExportResult } from "@opentelemetry/core";
import type { ReadableSpan, SpanExporter } from "@opentelemetry/sdk-trace-base";

/** Attribute keys that can carry client addresses, user agents, cookies or tokens: never exported. */
const DROP = new Set([
  "net.peer.ip",
  "net.peer.port",
  "net.sock.peer.addr",
  "net.sock.peer.port",
  "network.peer.address",
  "network.peer.port",
  "client.address",
  "client.port",
  "http.client_ip",
  "http.user_agent",
  "user_agent.original",
  "http.request.header.cookie",
  "http.request.header.authorization",
  "url.query",
]);
const URLISH = ["http.url", "url.full", "http.target"];

/** Removes PII-bearing attributes from a span in place (query strings are cut from URL attributes). */
export function scrubSpan(span: ReadableSpan): void {
  const attrs = span.attributes as Record<string, unknown>;
  for (const k of Object.keys(attrs)) {
    if (DROP.has(k) || k.startsWith("http.request.header.") || k.startsWith("http.response.header.")) {
      delete attrs[k];
    }
  }
  for (const k of URLISH) {
    const v = attrs[k];
    if (typeof v === "string") {
      const q = v.indexOf("?");
      if (q >= 0) attrs[k] = v.slice(0, q);
    }
  }
}

/** SpanExporter decorator applying {@link scrubSpan} before export. */
export class ScrubbingExporter implements SpanExporter {
  constructor(private readonly inner: SpanExporter) {}
  export(spans: ReadableSpan[], cb: (r: ExportResult) => void): void {
    for (const s of spans) scrubSpan(s);
    this.inner.export(spans, cb);
  }
  shutdown(): Promise<void> {
    return this.inner.shutdown();
  }
  forceFlush(): Promise<void> {
    return this.inner.forceFlush?.() ?? Promise.resolve();
  }
}
