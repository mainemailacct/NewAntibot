import { flaggedKey, hashIp } from "@antibot/contracts";
import type { FastifyPluginAsync } from "fastify";
import { z } from "zod";
import { runMigrations } from "../../clickhouse/migrate.js";
import { privacyCountQuery, privacyDeleteQuery, privacyExtraQueries } from "../../clickhouse/queries.js";
import { useServices } from "../../clickhouse/services.js";

const body = z
  .object({
    ip: z.string().min(2).max(64).optional(),
    ipHash: z.string().regex(/^[0-9a-f]{32}$/).optional(),
  })
  .strict()
  .refine((b) => (b.ip === undefined) !== (b.ipHash === undefined), { message: "provide exactly one of ip or ipHash" });

const plugin: FastifyPluginAsync = async (app) => {
  const { ch, redis } = useServices(app);
  const db = app.config.AB_CLICKHOUSE_DB;

  app.post("/privacy/delete", { preHandler: app.authenticate }, async (req, reply) => {
    if (req.auth.role !== "owner" && req.auth.role !== "admin") return reply.forbidden("admin role required");
    const b = body.parse(req.body);
    let ipHash: string;
    if (b.ipHash !== undefined) ipHash = b.ipHash;
    else {
      try {
        ipHash = hashIp(app.config.AB_IP_HASH_KEY, b.ip as string);
      } catch {
        return reply.badRequest("invalid ip address");
      }
    }
    const params = { orgId: req.auth.orgId, ipHash };

    await runMigrations(ch, db);
    const countRes = await ch.query({ query: privacyCountQuery(db), query_params: params, format: "JSONEachRow" });
    const [first] = await countRes.json<{ n: string | number }>();
    const matched = Number(first?.n ?? 0);
    // Tables keyed by request id (conversions, labels) or carrying their own ip hash (login_risk_events) go first: they read decision_events.
    const related: Record<string, number> = {};
    for (const q of privacyExtraQueries(db)) {
      const r = await ch.query({ query: q.count, query_params: params, format: "JSONEachRow" });
      const [row] = await r.json<{ n: string | number }>();
      related[q.table] = Number(row?.n ?? 0);
      if (related[q.table]) await ch.command({ query: q.delete, query_params: params });
    }
    if (matched > 0) await ch.command({ query: privacyDeleteQuery(db), query_params: params, clickhouse_settings: { mutations_sync: "2" } });
    // Hot per-IP state is not org-scoped: only clear it when this org actually held data for the hash.
    const heldData = matched > 0 || Object.values(related).some((n) => n > 0);
    const flagged = heldData ? await redis.del(flaggedKey(ipHash), `ab:ip:flagcand:${ipHash}`) : 0;

    // Audit-style line: never contains the raw IP.
    req.log.info(
      { event: "privacy.delete", orgId: req.auth.orgId, userId: req.auth.userId, ipHash, deletedEvents: matched, related, flaggedKeysDeleted: flagged },
      "analytics events deleted for ip hash",
    );
    return reply.code(202).send({ ipHash, status: "completed", deletedEvents: matched, flaggedKeysDeleted: flagged });
  });
};

export default plugin;
