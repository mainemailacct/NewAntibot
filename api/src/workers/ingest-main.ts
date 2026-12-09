import { createClickHouse } from "../clients/clickhouse.js";
import { connectNats } from "../clients/nats.js";
import { ensureDatabase } from "../clickhouse/migrate.js";
import { assertProductionSecrets, loadConfig } from "../config.js";
import { startIngest } from "./ingest-core.js";

/** Entry point: `npm run ingest -w api`. */
async function main(): Promise<void> {
  const cfg = loadConfig();
  assertProductionSecrets(cfg);
  const log = (msg: string, fields: Record<string, unknown> = {}) =>
    console.log(JSON.stringify({ level: "info", worker: "ingest", msg, ...fields }));
  await ensureDatabase(
    { url: cfg.AB_CLICKHOUSE_URL, username: cfg.AB_CLICKHOUSE_USER, password: cfg.AB_CLICKHOUSE_PASSWORD },
    cfg.AB_CLICKHOUSE_DB,
  );
  const ch = createClickHouse({
    url: cfg.AB_CLICKHOUSE_URL,
    database: cfg.AB_CLICKHOUSE_DB,
    username: cfg.AB_CLICKHOUSE_USER,
    password: cfg.AB_CLICKHOUSE_PASSWORD,
  });
  const nc = await connectNats(cfg.AB_NATS_URL);
  const handle = await startIngest({
    nc,
    ch,
    database: cfg.AB_CLICKHOUSE_DB,
    stream: cfg.AB_EVENTS_STREAM,
    subjects: [cfg.AB_EVENTS_SUBJECTS],
    decisionSubject: cfg.AB_EVENTS_DECISION_SUBJECT,
    conversionSubject: cfg.AB_EVENTS_CONVERSION_SUBJECT,
    loginSubject: cfg.AB_EVENTS_LOGIN_SUBJECT,
    dlqSubject: cfg.AB_EVENTS_DLQ_SUBJECT,
    consumer: cfg.AB_EVENTS_CONSUMER,
    batchSize: cfg.AB_INGEST_BATCH_SIZE,
    flushMs: cfg.AB_INGEST_FLUSH_MS,
    metricsAddr: cfg.AB_INGEST_METRICS_ADDR,
    log,
  });
  log("ingest started", { metricsPort: handle.metricsPort });

  let shuttingDown = false;
  const shutdown = async () => {
    if (shuttingDown) return;
    shuttingDown = true;
    log("draining");
    await handle.stop();
    await nc.drain();
    await ch.close();
    process.exit(0);
  };
  for (const sig of ["SIGINT", "SIGTERM"] as const) process.on(sig, () => void shutdown());
}

main().catch((err: unknown) => {
  console.error(JSON.stringify({ level: "error", worker: "ingest", msg: "fatal", err: String(err) }));
  process.exit(1);
});
