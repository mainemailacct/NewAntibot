/**
 * T-055 (M2 fix 17): the rollup path of `unresolved` is exact when a request's click and its final verdict fall into different
 * hours at the rollup window edges. Raw, rollup and the expected number must agree. Per-run ClickHouse database ab_t055_*; skipped without ClickHouse.
 */
import { createClient, type ClickHouseClient } from "@clickhouse/client";
import { randomBytes, randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { eventToRow, type ParsedEvent } from "../src/clickhouse/event.js";
import { runMigrations } from "../src/clickhouse/migrate.js";
import { unresolvedQuery, type Scope } from "../src/clickhouse/queries.js";
import { generateEvent, makeRng } from "../src/clickhouse/synthetic.js";

const DB = `ab_t055_u${randomBytes(4).toString("hex")}`;
const HOUR = 3600_000;
const MIN = 60_000;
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

const A = Math.floor(Date.now() / HOUR) * HOUR - 30 * HOUR; // rollup window start (hour aligned)
const B = A + 10 * HOUR; // rollup window end
const ORG_ENTER = randomUUID(); // click before the window, final inside
const ORG_LEAVE = randomUUID(); // click inside, final after the window
const ORG_BOTH = randomUUID();

const rng = makeRng(55);
function ev(org: string, request: string, ms: number, phase: ParsedEvent["phase"], outcome: ParsedEvent["outcome"], action: ParsedEvent["action"] = "ALLOW"): ParsedEvent {
  const e = generateEvent(rng, { orgId: org, linkIds: ["L1"] }, ms);
  return { ...e, request_id: request, event_type: "decision", phase, action, outcome, is_human: false, verified_agent: false, whitelisted: false, link_id: "L1", signals: [], category: "", country: "US" };
}
const req = (org: string, id: string, ms: number, outcome: ParsedEvent["outcome"]) => ev(org, id, ms, "request", outcome);
const sens = (org: string, id: string, ms: number) => ev(org, id, ms, "sensor", "destination");

describe.skipIf(!up)("rollup unresolved is exact at the window edges", () => {
  let ch: ClickHouseClient;
  beforeAll(async () => {
    ch = createClient({ url: "http://localhost:8123", username: "antibot", password: "antibot" });
    await ch.command({ query: `DROP DATABASE IF EXISTS ${DB}` });
    await runMigrations(ch, DB);
    const events = [
      // ENTER: one request clicks 10 min before A and resolves 5 min after A; one genuinely unresolved; one plain final
      req(ORG_ENTER, "r1", A - 10 * MIN, "sensor"), sens(ORG_ENTER, "r1", A + 5 * MIN),
      req(ORG_ENTER, "r3", A + 30 * MIN, "sensor"),
      req(ORG_ENTER, "r4", A + 2 * HOUR, "destination"),
      // LEAVE: one request clicks 5 min before B and resolves 10 min after B; one unresolved; one plain final
      req(ORG_LEAVE, "r2", B - 5 * MIN, "sensor"), sens(ORG_LEAVE, "r2", B + 10 * MIN),
      req(ORG_LEAVE, "r3", A + 30 * MIN, "sensor"),
      req(ORG_LEAVE, "r4", A + 2 * HOUR, "destination"),
      // BOTH edges at once, plus an unresolved request that straddles nothing
      req(ORG_BOTH, "r1", A - 10 * MIN, "sensor"), sens(ORG_BOTH, "r1", A + 5 * MIN),
      req(ORG_BOTH, "r2", B - 5 * MIN, "sensor"), sens(ORG_BOTH, "r2", B + 10 * MIN),
      req(ORG_BOTH, "r3", A + 30 * MIN, "sensor"), req(ORG_BOTH, "r5", B - 20 * MIN, "sensor"),
      req(ORG_BOTH, "r4", A + 2 * HOUR, "destination"),
    ];
    await ch.insert({ table: `${DB}.decision_events`, values: events.map(eventToRow), format: "JSONEachRow" });
  }, 60_000);
  afterAll(async () => {
    await ch?.command({ query: `DROP DATABASE IF EXISTS ${DB}` }).catch(() => undefined);
    await ch?.close();
  });

  const run = async (org: string, path: "raw" | "rollup") => {
    const sc: Scope = { db: DB, orgId: org, from: new Date(A - 30 * MIN), to: new Date(B + 30 * MIN), now: new Date(B + 6 * HOUR), path };
    const q = unresolvedQuery(sc);
    const rs = await ch.query({ query: q.sql, query_params: q.params, format: "JSONEachRow", clickhouse_settings: { output_format_json_quote_64bit_integers: 0 } });
    return Number(((await rs.json<{ n: number }>())[0] as { n: number }).n);
  };

  for (const [name, org, want] of [["click before / final inside", ORG_ENTER, 1], ["click inside / final after", ORG_LEAVE, 1], ["both edges", ORG_BOTH, 2]] as const) {
    it(`${name}: raw = rollup = ${want}`, async () => {
      expect(await run(org, "raw")).toBe(want);
      expect(await run(org, "rollup")).toBe(want);
    });
  }
});
