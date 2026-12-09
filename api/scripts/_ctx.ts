import { createClients } from "../src/clients/index.js";
import { loadConfig } from "../src/config.js";
import type { Ctx } from "../src/lib/ctx.js";
import { createTxtResolver } from "../src/lib/dns.js";
import { createScreener } from "../src/lib/screening/index.js";

/** Build a service-layer context from the environment for CLI scripts. */
export function scriptCtx(): { ctx: Ctx; close: () => Promise<void> } {
  const config = loadConfig();
  const clients = createClients(config);
  return {
    ctx: {
      config,
      db: clients.db,
      redis: clients.redis,
      screener: createScreener(config),
      txtResolver: createTxtResolver(),
    },
    close: clients.close,
  };
}
