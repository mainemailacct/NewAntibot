import { afterEach, describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import { propagation, trace } from "@opentelemetry/api";
import { W3CTraceContextPropagator } from "@opentelemetry/core";
import { BasicTracerProvider, InMemorySpanExporter, SimpleSpanProcessor, type ReadableSpan } from "@opentelemetry/sdk-trace-base";
import { buildApp } from "../src/app.js";
import { loadConfig } from "../src/config.js";
import type { Probes } from "../src/clients/index.js";
import { startMetricsServer } from "../src/telemetry/metrics.js";
import { scrubSpan } from "../src/telemetry/scrub.js";
import { applyTracingDefaults, startTracing, tracingEnabled } from "../src/telemetry/tracing.js";
import { traceBatch } from "../src/telemetry/ingest-trace.js";

const up = async () => true;
const probes: Probes = { postgres: up, redis: up, clickhouse: up, nats: up };

let app: FastifyInstance | undefined;
afterEach(async () => {
  await app?.close();
  app = undefined;
});

describe("API /metrics", () => {
  it("records request durations by route template and serves them on a separate listener", async () => {
    app = await buildApp({ config: loadConfig({}), probes });
    await app.inject({ method: "GET", url: "/v1/healthz?secret=1" });
    await app.inject({ method: "GET", url: "/definitely/not/a/route/abc123" });
    const body = await app.metricsRegistry.metrics();
    expect(body).toMatch(/ab_api_request_duration_seconds_bucket\{[^}]*method="GET"[^}]*route="\/v1\/healthz"[^}]*status="2xx"/);
    expect(body).toMatch(/route="unmatched"[^}]*status="4xx"/);
    expect(body).not.toContain("abc123");
    expect(body).not.toContain("secret=1");
    expect(body).toContain("ab_api_process_cpu_user_seconds_total");

    const srv = await startMetricsServer("127.0.0.1:0", app.metricsRegistry);
    try {
      const port = (srv.address() as { port: number }).port;
      const ok = await fetch(`http://127.0.0.1:${port}/metrics`);
      expect(ok.status).toBe(200);
      expect(await ok.text()).toContain("ab_api_request_duration_seconds");
      expect((await fetch(`http://127.0.0.1:${port}/other`)).status).toBe(404);
      // the public API port does not expose /metrics
      const pub = await app.inject({ method: "GET", url: "/metrics" });
      expect(pub.statusCode).toBe(404);
    } finally {
      srv.close();
    }
  });
});

describe("tracing disabled path", () => {
  it("is a no-op without an OTLP endpoint (no SDK, no env changes)", async () => {
    const env: Record<string, string | undefined> = {};
    expect(tracingEnabled(env)).toBe(false);
    expect(await startTracing("antibot-api", env)).toBeUndefined();
    expect(env).toEqual({});
  });

  it("applies the spec defaults when enabled, never overriding explicit values", () => {
    const env: Record<string, string | undefined> = { OTEL_EXPORTER_OTLP_ENDPOINT: "http://c:4318", OTEL_SERVICE_NAME: "mine" };
    expect(tracingEnabled(env)).toBe(true);
    applyTracingDefaults("antibot-api", env);
    expect(env.OTEL_SERVICE_NAME).toBe("mine");
    expect(env.OTEL_TRACES_SAMPLER).toBe("parentbased_traceidratio");
    expect(env.OTEL_TRACES_SAMPLER_ARG).toBe("0.01");
  });

  it("traceBatch without a registered SDK or traceparent does nothing and never throws", () => {
    expect(() => traceBatch([{ headers: undefined }, { headers: { get: () => "" } }], 1, 2, "decision_events", new Set())).not.toThrow();
  });
});

describe("span scrubbing", () => {
  it("drops addresses, user agents and query strings", () => {
    const span = {
      attributes: {
        "net.peer.ip": "203.0.113.9",
        "http.user_agent": "Mozilla",
        "http.target": "/v1/x?token=abc",
        "http.url": "http://api/v1/x?token=abc",
        "http.request.header.cookie": "sid=1",
        "http.method": "GET",
      },
    } as unknown as ReadableSpan;
    scrubSpan(span);
    expect(span.attributes).toEqual({ "http.target": "/v1/x", "http.url": "http://api/v1/x", "http.method": "GET" });
  });
});

describe("ingest trace link", () => {
  it("creates ingest.event + clickhouse.insert as children of the edge span from the traceparent header", () => {
    const exporter = new InMemorySpanExporter();
    const provider = new BasicTracerProvider({ spanProcessors: [new SimpleSpanProcessor(exporter)] });
    trace.setGlobalTracerProvider(provider);
    propagation.setGlobalPropagator(new W3CTraceContextPropagator());
    const traceId = "4bf92f3577b34da6a3ce929d0e0e4736";
    const spanId = "00f067aa0ba902b7";
    const msgs = [
      { headers: { get: (k: string) => (k === "traceparent" ? `00-${traceId}-${spanId}-01` : "") } },
      { headers: undefined },
    ];
    traceBatch(msgs, Date.now() - 5, Date.now(), "decision_events", new Set());
    const spans = exporter.getFinishedSpans();
    expect(spans.map((s) => s.name).sort()).toEqual(["clickhouse.insert", "ingest.event"]);
    const ev = spans.find((s) => s.name === "ingest.event")!;
    expect(ev.spanContext().traceId).toBe(traceId);
    const parent = ev as unknown as { parentSpanId?: string; parentSpanContext?: { spanId: string } };
    expect(parent.parentSpanContext?.spanId ?? parent.parentSpanId).toBe(spanId);
    trace.disable();
    propagation.disable();
  });
});
