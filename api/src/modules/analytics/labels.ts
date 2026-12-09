import type { ClickHouseClient } from "@clickhouse/client";
import { writeAudit } from "../../lib/audit.js";
import type { Ctx } from "../../lib/ctx.js";
import { forbidden, notFound } from "../../lib/errors.js";
import { chDate } from "../../clickhouse/queries.js";
import type { AuthContext } from "../../types/fastify.js";

/** Scope an API key needs to record `source: harness` labels (dev only). */
export const HARNESS_LABEL_SCOPE = "labels:harness";

/** Authentication context plus the optional API-key scopes (set by the API-key authenticator; absent for sessions). */
export type ScopedAuth = AuthContext & { scopes?: readonly string[] };

export interface LabelDeps {
  ch: ClickHouseClient;
  db: string;
  ctx: Pick<Ctx, "db">;
  env: "dev" | "prod";
}

export interface LabelInput {
  requestId: string;
  label: "human" | "bot";
  note?: string | undefined;
  source: "manual" | "harness";
}

/**
 * Store a ground-truth label for a request of the caller's org (404 when the org has no event with that request ID, so
 * IDs of other orgs are indistinguishable from unknown ones) and audit-log it. `source: harness` is refused unless
 * AB_ENV=dev and the caller authenticated with an API key carrying the scope {@link HARNESS_LABEL_SCOPE}.
 */
export async function createLabel(d: LabelDeps, auth: ScopedAuth, input: LabelInput) {
  if (input.source === "harness") {
    if (d.env !== "dev") throw forbidden("Harness labels are only accepted when AB_ENV=dev", "harness_disabled");
    if (!auth.scopes?.includes(HARNESS_LABEL_SCOPE)) {
      throw forbidden(`Harness labels need an API key with scope ${HARNESS_LABEL_SCOPE}`, "harness_scope_required");
    }
  }
  const rs = await d.ch.query({
    query: `SELECT count() AS n FROM ${d.db}.decision_events WHERE org_id = {orgId:String} AND request_id = {rid:String}`,
    query_params: { orgId: auth.orgId, rid: input.requestId },
    format: "JSONEachRow",
    clickhouse_settings: { output_format_json_quote_64bit_integers: 0 },
  });
  const [r] = await rs.json<{ n: number }>();
  if (!r || Number(r.n) === 0) throw notFound("Unknown request");

  const now = new Date();
  const note = input.note ?? "";
  await d.ch.insert({
    table: `${d.db}.decision_labels`,
    values: [{ request_id: input.requestId, org_id: auth.orgId, ts: chDate(now), label: input.label, source: input.source, note }],
    format: "JSONEachRow",
  });
  await writeAudit(d.ctx.db, {
    orgId: auth.orgId,
    actorId: auth.userId,
    action: "label.create",
    entityType: "decision_label",
    entityId: input.requestId,
    diff: { after: { label: input.label, source: input.source, note } },
  });
  return { requestId: input.requestId, label: input.label, source: input.source, note: input.note ?? null, ts: now.toISOString() };
}
