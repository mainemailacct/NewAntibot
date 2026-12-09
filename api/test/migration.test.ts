import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { drizzle } from "drizzle-orm/postgres-js";
import { migrate } from "drizzle-orm/postgres-js/migrator";
import postgres from "postgres";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { migrationsFolder } from "../src/db/index.js";
import { TEST_DB_URL } from "./global-setup.js";

const NAME = `${TEST_DB_URL.split("/").pop()}_mig`;
const ADMIN = process.env.AB_TEST_PG_ADMIN_URL ?? "postgres://antibot:antibot@localhost:5432/postgres";
const URL_ = ADMIN.replace(/\/[^/]*$/, `/${NAME}`);
let tmp: string;

beforeAll(async () => {
  const a = postgres(ADMIN, { max: 1, onnotice: () => {} });
  await a.unsafe(`DROP DATABASE IF EXISTS ${NAME} WITH (FORCE)`);
  await a.unsafe(`CREATE DATABASE ${NAME}`);
  await a.end();
  tmp = mkdtempSync(join(tmpdir(), "ab-mig-"));
});
afterAll(async () => {
  const a = postgres(ADMIN, { max: 1, onnotice: () => {} });
  await a.unsafe(`DROP DATABASE IF EXISTS ${NAME} WITH (FORCE)`);
  await a.end();
  rmSync(tmp, { recursive: true, force: true });
});

describe("migrations on an existing M1 database", () => {
  it("apply 0001+ on top of M1 data without data loss and keep M1 rows usable", async () => {
    // M1 state = only the first migration.
    cpSync(migrationsFolder, tmp, { recursive: true });
    const journalPath = join(tmp, "meta", "_journal.json");
    const full = JSON.parse(readFileSync(journalPath, "utf8")) as { entries: unknown[] };
    expect(full.entries.length).toBeGreaterThanOrEqual(2);
    writeFileSync(journalPath, JSON.stringify({ ...full, entries: full.entries.slice(0, 1) }));
    const sql = postgres(URL_, { max: 1, onnotice: () => {} });
    try {
      await migrate(drizzle(sql), { migrationsFolder: tmp });
      const uid = "01900000-0000-7000-8000-000000000001";
      const oid = "01900000-0000-7000-8000-000000000002";
      await sql`insert into users (id,email,name,password_hash) values (${uid},'m1@example.com','M1','hash-m1')`;
      await sql`insert into orgs (id,name) values (${oid},'M1 Org')`;
      await sql`insert into memberships (user_id,org_id,role) values (${uid},${oid},'owner')`;
      await sql`insert into audit_log (id,org_id,actor_id,action,entity_type,entity_id) values ('01900000-0000-7000-8000-000000000003',${oid},${uid},'x','user',${uid})`;
      // the new tables do not exist yet
      await expect(sql`select 1 from api_keys`).rejects.toThrow();

      await migrate(drizzle(sql), { migrationsFolder }); // full set
      const [u] = await sql`select email,name,password_hash,platform_role,totp_secret_enc,totp_enabled_at,totp_last_step from users where id=${uid}`;
      expect(u).toMatchObject({ email: "m1@example.com", name: "M1", password_hash: "hash-m1", platform_role: null, totp_secret_enc: null, totp_enabled_at: null, totp_last_step: null });
      expect(await sql`select 1 from memberships where user_id=${uid} and role='owner'`).toHaveLength(1);
      expect(await sql`select 1 from audit_log`).toHaveLength(1);
      for (const tbl of ["api_keys", "org_invites", "totp_recovery_codes"]) {
        expect(await sql.unsafe(`select 1 from ${tbl}`)).toHaveLength(0);
      }
      // re-running is a no-op
      await migrate(drizzle(sql), { migrationsFolder });
    } finally {
      await sql.end();
    }
  });
});
