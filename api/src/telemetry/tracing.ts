/**
 * OpenTelemetry tracing for the API and the ingest worker (architecture 17.4).
 *
 * Fully off unless OTEL_EXPORTER_OTLP_ENDPOINT / OTEL_EXPORTER_OTLP_TRACES_ENDPOINT is set: in that case the
 * SDK packages are never even imported and `startTracing` resolves to `undefined`. Defaults follow the spec:
 * `parentbased_traceidratio` at 0.01 (override with the standard OTEL_TRACES_SAMPLER / OTEL_TRACES_SAMPLER_ARG).
 *
 * It must run before the application modules are imported (entry points do `await startTracing(...)` and then
 * `await import("./main.js")`), so that the http / ioredis / undici / fastify instrumentations can patch them.
 */
import type { NodeSDK } from "@opentelemetry/sdk-node";
import { ScrubbingExporter } from "./scrub.js";

export type TracingEnv = Record<string, string | undefined>;

/** True when an OTLP endpoint is configured. */
export function tracingEnabled(env: TracingEnv = process.env): boolean {
  return Boolean(env.OTEL_EXPORTER_OTLP_ENDPOINT || env.OTEL_EXPORTER_OTLP_TRACES_ENDPOINT);
}

/** Applies the architecture defaults to the standard OTEL_* variables (never overriding explicit values). */
export function applyTracingDefaults(serviceName: string, env: TracingEnv = process.env): void {
  env.OTEL_SERVICE_NAME ||= serviceName;
  env.OTEL_TRACES_SAMPLER ||= "parentbased_traceidratio";
  if (env.OTEL_TRACES_SAMPLER === "parentbased_traceidratio" || env.OTEL_TRACES_SAMPLER === "traceidratio") {
    env.OTEL_TRACES_SAMPLER_ARG ||= "0.01";
  }
  env.OTEL_BSP_SCHEDULE_DELAY ||= "1000";
  env.OTEL_METRICS_EXPORTER ||= "none";
  env.OTEL_LOGS_EXPORTER ||= "none";
}

/**
 * Starts the Node SDK. Returns a shutdown function (flushes spans), or `undefined` when tracing is off.
 * Never throws: a broken tracing setup must not stop the service.
 */
export async function startTracing(serviceName: string, env: TracingEnv = process.env): Promise<(() => Promise<void>) | undefined> {
  if (!tracingEnabled(env)) return undefined;
  try {
    applyTracingDefaults(serviceName, env);
    const [{ NodeSDK }, { OTLPTraceExporter }, { HttpInstrumentation }, { IORedisInstrumentation }, { UndiciInstrumentation }, { FastifyInstrumentation }] =
      await Promise.all([
        import("@opentelemetry/sdk-node"),
        import("@opentelemetry/exporter-trace-otlp-http"),
        import("@opentelemetry/instrumentation-http"),
        import("@opentelemetry/instrumentation-ioredis"),
        import("@opentelemetry/instrumentation-undici"),
        import("@opentelemetry/instrumentation-fastify"),
      ]);
    const sdk: NodeSDK = new NodeSDK({
      traceExporter: new ScrubbingExporter(new OTLPTraceExporter()),
      instrumentations: [
        new HttpInstrumentation({
          ignoreIncomingRequestHook: (req) => {
            const u = req.url ?? "";
            return u.startsWith("/metrics") || u.startsWith("/v1/healthz") || u.startsWith("/v1/readyz");
          },
        }),
        new FastifyInstrumentation(),
        new IORedisInstrumentation({ dbStatementSerializer: (cmdName) => cmdName }),
        new UndiciInstrumentation(),
      ],
    });
    sdk.start();
    return async () => {
      try {
        await sdk.shutdown();
      } catch {
        /* best effort */
      }
    };
  } catch (err) {
    console.error(JSON.stringify({ level: "warn", msg: "tracing disabled: failed to start", err: String(err) }));
    return undefined;
  }
}
