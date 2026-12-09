import { startTracing } from "../telemetry/tracing.js";

/** Entry point: `npm run ingest -w api`. Tracing starts first (off without OTEL_EXPORTER_OTLP_ENDPOINT). */
const stopTracing = await startTracing("antibot-ingest");
if (stopTracing) {
  // flush spans on shutdown; ingest-main exits the process after draining, so give the exporter a head start
  for (const sig of ["SIGINT", "SIGTERM"] as const) process.once(sig, () => void stopTracing());
}
await import("./ingest-main.js");
