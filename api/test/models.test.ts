import { createClient } from "@clickhouse/client";
import { eq } from "drizzle-orm";
import { Redis } from "ioredis";
import { createHash, randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { eventToRow } from "../src/clickhouse/event.js";
import { generateEvent, makeRng } from "../src/clickhouse/synthetic.js";
import { auditLog, users } from "../src/db/schema.js";
import { call, makeEnv, register, setRole, type Session, type TestEnv } from "./helpers.js";
import { checkResponse } from "./openapi.js";
import { TEST_REDIS_URL } from "./global-setup.js";

const RUN = randomBytes(4).toString("hex");
const DB = `ab_t037_o${RUN}`;
const dir = mkdtempSync(join(tmpdir(), "ab-models-"));
const sha = (b: string) => createHash("sha256").update(b).digest("hex");

function writeModel(version: string, o: { body?: string; metaSha?: string; deployable?: boolean; createdAt: string }): string {
  const body = o.body ?? `{"learner":"${version}"}`;
  mkdirSync(join(dir, version), { recursive: true });
  writeFileSync(join(dir, version, "model.json"), body);
  writeFileSync(
    join(dir, version, "meta.json"),
    JSON.stringify({ version, sha256: o.metaSha ?? sha(body), createdAt: o.createdAt, deployable: o.deployable ?? true, synthetic: true, metrics: { rocAuc: 0.9 }, thresholds: { balanced: { challenge: 45, bot: 80 } } }),
  );
  return o.metaSha ?? sha(body);
}
const V1 = "20261101-1000-aaaaaaa";
const V2 = "20261120-1000-bbbbbbb";
const VBAD = "20261125-1000-ccccccc";
const VND = "20261126-1000-ddddddd";

let t: TestEnv;
let admin: Session;
let member: Session;
let sub: Redis;
const msgs: string[] = [];
const up = await (async () => {
  try {
    const c = createClient({ url: "http://localhost:8123", username: "antibot", password: "antibot", request_timeout: 2000 });
    const ok = (await c.ping()).success;
    await c.close();
    return ok;
  } catch {
    return false;
  }
})();

beforeAll(async () => {
  writeModel(V1, { createdAt: "2026-11-01T10:00:00Z" });
  writeModel(V2, { createdAt: "2026-11-20T10:00:00Z" });
  writeModel(VBAD, { createdAt: "2026-11-25T10:00:00Z", metaSha: "0".repeat(64) });
  writeModel(VND, { createdAt: "2026-11-26T10:00:00Z", deployable: false });
  mkdirSync(join(dir, "not-a-model"));
  t = await makeEnv({ AB_MODEL_DIR: dir, AB_CLICKHOUSE_DB: DB });
  admin = await register(t.app, "padmin");
  await t.db.update(users).set({ platformRole: "admin" }).where(eq(users.id, admin.userId));
  member = await register(t.app, "plain");
  await t.redis.del("ab:model:active");
  sub = new Redis(TEST_REDIS_URL);
  await sub.subscribe("ab:config:events");
  sub.on("message", (_c, m) => msgs.push(m));
});
afterAll(async () => {
  await t.redis.del("ab:model:active");
  await t.close();
  sub?.disconnect();
  rmSync(dir, { recursive: true, force: true });
  if (up) {
    const ch = createClient({ url: "http://localhost:8123", username: "antibot", password: "antibot" });
    await ch.command({ query: `DROP DATABASE IF EXISTS ${DB}` });
    await ch.close();
  }
});

describe("GET /models", () => {
  it("is platform admin only", async () => {
    expect((await call(t.app, "GET", "/v1/models")).statusCode).toBe(401);
    const r = await call(t.app, "GET", "/v1/models", { cookie: member.cookie });
    expect(r.statusCode).toBe(403);
    checkResponse("/models", "get", r);
    await setRole(t.db, admin, "owner"); // the org role does not matter
  });
  it("lists the directory newest first with the active state", async () => {
    const r = await call(t.app, "GET", "/v1/models", { cookie: admin.cookie });
    expect(r.statusCode).toBe(200); // (the array-of-$ref response cannot be checked by checkResponse; the Model schema is checked on activate)
    const items = r.json() as { version: string; active: boolean; mode: string | null; sha256: string; activeOrgs: string[] }[];
    expect(items.map((m) => m.version)).toEqual([VND, VBAD, V2, V1]);
    expect(items.every((m) => !m.active && m.mode === null && m.activeOrgs.length === 0)).toBe(true);
    expect(items[2]?.sha256).toBe(sha(`{"learner":"${V2}"}`));
  });
});

describe("POST /models/{version}/activate", () => {
  it("writes ab:model:active exactly like the Go registry marshals it and notifies the edge", async () => {
    msgs.length = 0;
    const r = await call(t.app, "POST", `/v1/models/${V2}/activate`, { cookie: admin.cookie, body: { mode: "shadow" } });
    expect(r.statusCode, r.body).toBe(200);
    checkResponse("/models/{version}/activate", "post", r);
    expect(r.json()).toMatchObject({ version: V2, active: true, mode: "shadow", activeOrgs: [], file: "model.json" });
    // byte-for-byte: key order version, sha256, file, mode; activeOrgs omitted when empty (= every org)
    expect(await t.redis.get("ab:model:active")).toBe(`{"version":"${V2}","sha256":"${sha(`{"learner":"${V2}"}`)}","file":"model.json","mode":"shadow"}`);
    await new Promise((res) => setTimeout(res, 150));
    expect(msgs).toContain('{"type":"model.changed"}');

    const o1 = randomBytes(4).toString("hex");
    const a = await call(t.app, "POST", `/v1/models/${V1}/activate`, { cookie: admin.cookie, body: { mode: "active", activeOrgs: [o1, o1, "*"] } });
    expect(a.statusCode).toBe(200);
    expect(await t.redis.get("ab:model:active")).toBe(`{"version":"${V1}","sha256":"${sha(`{"learner":"${V1}"}`)}","file":"model.json","mode":"active","activeOrgs":["${o1}","*"]}`);
    const list = (await call(t.app, "GET", "/v1/models", { cookie: admin.cookie })).json() as { version: string; active: boolean; mode: string; activeOrgs: string[] }[];
    expect(list.find((m) => m.active)).toMatchObject({ version: V1, mode: "active", activeOrgs: [o1, "*"] });
    expect(list.filter((m) => m.active)).toHaveLength(1);
    // audit
    const rows = await t.db.select().from(auditLog).where(eq(auditLog.action, "model.activate"));
    expect(rows.map((x) => x.entityId).sort()).toEqual([V1, V2].sort());
  });
  it("refuses: sha mismatch, non-deployable in active mode, unknown/traversal versions, bad bodies, non-admins", async () => {
    const before = await t.redis.get("ab:model:active");
    const bad = await call(t.app, "POST", `/v1/models/${VBAD}/activate`, { cookie: admin.cookie, body: { mode: "shadow" } });
    expect(bad.statusCode).toBe(422);
    expect(bad.json().error.code).toBe("model_integrity");
    const nd = await call(t.app, "POST", `/v1/models/${VND}/activate`, { cookie: admin.cookie, body: { mode: "active" } });
    expect(nd.statusCode).toBe(422);
    expect(nd.json().error.code).toBe("model_not_deployable");
    expect((await call(t.app, "POST", `/v1/models/${VND}/activate`, { cookie: admin.cookie, body: { mode: "shadow" } })).statusCode).toBe(200);
    for (const v of ["nope", "not-a-model", "..%2F..%2Fetc", "a%2Fb"]) {
      const r = await call(t.app, "POST", `/v1/models/${v}/activate`, { cookie: admin.cookie, body: { mode: "shadow" } });
      expect([404, 400], v).toContain(r.statusCode);
    }
    expect((await call(t.app, "POST", `/v1/models/${V1}/activate`, { cookie: admin.cookie, body: { mode: "full" } })).statusCode).toBe(400);
    expect((await call(t.app, "POST", `/v1/models/${V1}/activate`, { cookie: admin.cookie, body: { mode: "active", activeOrgs: ["a b"] } })).statusCode).toBe(400);
    expect((await call(t.app, "POST", `/v1/models/${V1}/activate`, { cookie: member.cookie, body: { mode: "shadow" } })).statusCode).toBe(403);
    expect(await t.redis.get("ab:model:active")).not.toBe(null);
    expect(before).not.toBe(null);
  });
});

describe.skipIf(!up)("GET /models/{version}/shadow-metrics", () => {
  const MV = V2;
  it("computes agreement, flips and would-be FP / recall against the final verdict", async () => {
    const ch = createClient({ url: "http://localhost:8123", username: "antibot", password: "antibot" });
    try {
      // the route migrates the database lazily; do it now so the test can insert
      const { runMigrations } = await import("../src/clickhouse/migrate.js");
      await runMigrations(ch, DB);
      const rng = makeRng(8);
      const now = Date.now();
      const ev = (rid: string, o: object) => eventToRow({ ...generateEvent(rng, { orgId: "any-org", linkIds: ["L1"] }, now - 60_000), request_id: rid, event_type: "decision", phase: "request", outcome: "destination", mode: "balanced", model_version: MV, ...o } as never);
      const human = { action: "ALLOW", is_human: true };
      const bot = { action: "BLOCK", is_human: false, outcome: "block" };
      const rows = [
        ev("m1", { ...human, log_odds: -2, model_log_odds: 3 }),
        ev("m2", { ...human, log_odds: -2, model_log_odds: -0.5 }),
        ev("m3", { ...bot, log_odds: 0, model_log_odds: 2 }),
        ev("m4", { ...bot, log_odds: -1, model_log_odds: 0.5 }),
        ev("m5", { ...bot, log_odds: 1.5, model_log_odds: 1.5, model_applied: true }),
        ev("m6", { ...human, log_odds: 0, model_log_odds: 3, model_version: "other-version" }),
      ];
      await ch.insert({ table: `${DB}.decision_events`, values: rows, format: "JSONEachRow" });
      await ch.insert({
        table: `${DB}.decision_labels`, format: "JSONEachRow",
        values: [
          { request_id: "m1", org_id: "any-org", ts: "2026-11-30 10:00:00.000", label: "human", source: "manual", note: "" },
          { request_id: "m3", org_id: "any-org", ts: "2026-11-30 10:00:00.000", label: "bot", source: "manual", note: "" },
        ],
      });
    } finally {
      await ch.close();
    }
    const from = new Date(Date.now() - 3600_000).toISOString();
    const to = new Date(Date.now() + 3600_000).toISOString();
    const r = await call(t.app, "GET", `/v1/models/${MV}/shadow-metrics`, { cookie: admin.cookie, query: { from, to } });
    expect(r.statusCode, r.body).toBe(200);
    checkResponse("/models/{version}/shadow-metrics", "get", r);
    const m = r.json();
    expect(m).toMatchObject({ version: MV, events: 5, agreementRate: 0.4, meanAbsLogOdds: 1.5, flipsToBot: 3, flipsToHuman: 0, humans: 2, bots: 3 });
    expect(m.labelled).toEqual({ events: 2, ruleAccuracy: 1, modelAccuracy: 0.5 });
    expect(m.agreementWithFinal).toEqual({ model: 0.6, rule: 0.8 });
    expect(m.byMode.balanced).toMatchObject({
      humanFpRate: { model: 0.5, rule: 0 },
      botRecall: { model: 0.666667, rule: 0.666667 },
      botLevelRecall: { model: 0.666667, rule: 0 },
    });
    expect(m.byMode.strict.thresholds).toEqual({ challenge: 30, bot: 60 });
    expect((await call(t.app, "GET", `/v1/models/${MV}/shadow-metrics`, { cookie: member.cookie })).statusCode).toBe(403);
    expect((await call(t.app, "GET", "/v1/models/unknown/shadow-metrics", { cookie: admin.cookie })).statusCode).toBe(404);
  }, 60_000);
});
