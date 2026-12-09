import { startTracing } from "./telemetry/tracing.js";

/**
 * Entry point of the API. Tracing starts first (a no-op without OTEL_EXPORTER_OTLP_ENDPOINT) so the
 * instrumentations can patch http/ioredis/fastify before the application modules load.
 */
const stopTracing = await startTracing("antibot-api");
if (stopTracing) {
  for (const sig of ["SIGINT", "SIGTERM"] as const) process.once(sig, () => void stopTracing());
}
await import("./main.js");
