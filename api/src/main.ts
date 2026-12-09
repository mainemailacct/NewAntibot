import { buildApp } from "./app.js";
import { assertProductionSecrets, loadConfig } from "./config.js";
import { runMigrations } from "./db/index.js";
import { applyPlatformAdmins } from "./lib/platform.js";
import { useServices } from "./clickhouse/services.js";
import { runMigrations as runChMigrations } from "./clickhouse/migrate.js";
import { startAlertWorker } from "./modules/alerts/service.js";
import { resyncAll } from "./lib/publish/index.js";
import { startMetricsServer } from "./telemetry/metrics.js";

const config = loadConfig();
assertProductionSecrets(config);
const app = await buildApp({
  config,
  logger: {
    level: "info",
    // Never log client IPs or query strings (privacy: ipHash only).
    serializers: {
      req: (r) => ({ method: r.method, url: r.url.split("?")[0], reqId: r.id }),
    },
  },
});

for (const sig of ["SIGINT", "SIGTERM"] as const) {
  process.on(sig, () => {
    app.close().finally(() => process.exit(0));
  });
}

try {
  if (config.AB_ENV === "dev") await runMigrations(app.ctx.db);
  const admins = await applyPlatformAdmins(app.ctx);
  if (admins > 0) app.log.info({ admins }, "platform admins applied");
  const r = await resyncAll(app.ctx);
  app.log.info(r, "redis resync complete");
  if (config.AB_ALERTS_ENABLED) {
    const { ch } = useServices(app);
    const stop = startAlertWorker({ config, ctx: app.ctx, ch, log: app.log, prepare: () => runChMigrations(ch, config.AB_CLICKHOUSE_DB) });
    app.addHook("onClose", async () => stop());
  }
  if (config.AB_API_METRICS_ADDR) {
    // private listener (not the public API port); a bind failure must not stop the API
    try {
      const ms = await startMetricsServer(config.AB_API_METRICS_ADDR, app.metricsRegistry);
      app.addHook("onClose", async () => void ms.close());
    } catch (err) {
      app.log.warn({ err }, "metrics listener disabled");
    }
  }
  await app.listen({ port: config.AB_API_PORT, host: config.AB_API_HOST });
} catch (err) {
  app.log.error({ err }, "failed to start");
  process.exit(1);
}
