import { migrate } from "drizzle-orm/postgres-js/migrator";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createPostgres } from "../clients/postgres.js";
import * as schema from "./schema.js";

export { schema };
export type Db = ReturnType<typeof createPostgres>["db"];

const here = dirname(fileURLToPath(import.meta.url));
/** Folder holding the drizzle-kit generated SQL migrations. */
export const migrationsFolder = join(here, "..", "..", "drizzle");

/** Apply pending migrations (idempotent). */
export async function runMigrations(db: Db): Promise<void> {
  await migrate(db, { migrationsFolder });
}
