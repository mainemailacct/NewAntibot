import { createClients } from "../clients/index.js";
import { loadConfig } from "../config.js";
import { runMigrations } from "./index.js";

/** CLI: apply pending migrations (`npm run db:migrate -w api`, or `docker run … migrate`). */
const clients = createClients(loadConfig());
try {
  await runMigrations(clients.db);
  console.log("migrations applied");
} finally {
  await clients.close();
}
