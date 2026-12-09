import { eq } from "drizzle-orm";
import type { FastifyInstance, FastifyRequest } from "fastify";
import { z } from "zod";
import { MODE_THRESHOLDS, shadowMetricsQuery } from "../../clickhouse/queries.js";
import { runMigrations } from "../../clickhouse/migrate.js";
import { useServices } from "../../clickhouse/services.js";
import { users } from "../../db/schema.js";
import { writeAudit } from "../../lib/audit.js";
import { forbidden, notFound } from "../../lib/errors.js";
import { activateModel, listMetas, readActive, readMeta, toApiModel, VERSION_RE } from "./service.js";

const ORG_RE = /^(\*|[A-Za-z0-9_-]{1,64})$/;
const activateBody = z
  .object({ mode: z.enum(["shadow", "active"]), activeOrgs: z.array(z.string().regex(ORG_RE)).max(1000).optional() })
  .strict();
const iso = z.string().datetime({ offset: true });
const metricsQuery = z.object({ from: iso.optional(), to: iso.optional() }).transform((q, ctx) => {
  const to = q.to ? new Date(q.to) : new Date();
  const from = q.from ? new Date(q.from) : new Date(to.getTime() - 7 * 24 * 3600_000);
  if (from.getTime() >= to.getTime()) {
    ctx.addIssue({ code: "custom", message: "from must be before to", path: ["from"] });
    return z.NEVER;
  }
  return { from, to };
});

const num = (v: unknown): number => Number(v ?? 0);
const ratio = (a: number, b: number): number => (b > 0 ? Math.round((a / b) * 1e6) / 1e6 : 0);

/**
 * Model registry API (architecture 16.5): `GET /models`, `POST /models/{version}/activate`, `GET /models/{version}/shadow-metrics`.
 * Platform admin only and session-only (models are global; API keys never reach these routes).
 */
export default async function modelsModule(app: FastifyInstance): Promise<void> {
  const { ctx } = app;
  const { ch } = useServices(app);
  const dir = app.config.AB_MODEL_DIR;
  const platformAdmin = async (req: FastifyRequest) => {
    const [u] = await ctx.db.select({ platformRole: users.platformRole }).from(users).where(eq(users.id, req.auth.userId)).limit(1);
    if (u?.platformRole !== "admin") throw forbidden("Platform admin only");
  };
  const guard = { preHandler: [app.authenticate, platformAdmin] };

  app.get("/models", guard, async () => {
    const [metas, active] = await Promise.all([listMetas(dir), readActive(ctx.redis)]);
    return metas.map((m) => toApiModel(m, active));
  });

  app.post<{ Params: { version: string } }>("/models/:version/activate", guard, async (req) => {
    const { version } = req.params;
    if (!VERSION_RE.test(version)) throw notFound("Unknown model");
    const body = activateBody.parse(req.body);
    const before = await readActive(ctx.redis);
    const { registry, meta } = await activateModel(ctx.redis, dir, version, body.mode, body.activeOrgs);
    await writeAudit(ctx.db, {
      orgId: req.auth.orgId, actorId: req.auth.userId, action: "model.activate", entityType: "model", entityId: version,
      diff: { before: before ? { version: before.version, mode: before.mode, activeOrgs: before.activeOrgs ?? [] } : null, after: { version, mode: registry.mode, activeOrgs: registry.activeOrgs ?? [] } },
    });
    return toApiModel(meta, registry);
  });

  let migrated: Promise<unknown> | undefined;
  app.get<{ Params: { version: string } }>("/models/:version/shadow-metrics", guard, async (req) => {
    const { version } = req.params;
    if (!VERSION_RE.test(version) || !(await readMeta(dir, version))) throw notFound("Unknown model");
    const q = metricsQuery.parse(req.query);
    migrated ??= runMigrations(ch, app.config.AB_CLICKHOUSE_DB).catch((err: unknown) => {
      migrated = undefined;
      throw err;
    });
    await migrated;
    const sq = shadowMetricsQuery(app.config.AB_CLICKHOUSE_DB, version, q.from, q.to);
    const rs = await ch.query({ query: sq.sql, query_params: sq.params, format: "JSONEachRow", clickhouse_settings: { output_format_json_quote_64bit_integers: 0 } });
    const r = (await rs.json<Record<string, unknown>>())[0] ?? {};
    const events = num(r.events);
    const humans = num(r.humans), bots = num(r.bots);
    const byMode = Object.fromEntries(
      (Object.keys(MODE_THRESHOLDS) as (keyof typeof MODE_THRESHOLDS)[]).map((m) => [
        m,
        {
          thresholds: MODE_THRESHOLDS[m],
          humanFpRate: { model: ratio(num(r[`${m}_fp_model`]), humans), rule: ratio(num(r[`${m}_fp_rule`]), humans) },
          botRecall: { model: ratio(num(r[`${m}_rec_model`]), bots), rule: ratio(num(r[`${m}_rec_rule`]), bots) },
          botLevelRecall: { model: ratio(num(r[`${m}_botrec_model`]), bots), rule: ratio(num(r[`${m}_botrec_rule`]), bots) },
        },
      ]),
    );
    const labelled = num(r.labelled);
    return {
      version, events,
      agreementRate: events > 0 ? ratio(num(r.agree), events) : 1,
      meanAbsLogOdds: Math.round(num(r.mean_abs) * 1e6) / 1e6,
      flipsToBot: num(r.to_bot),
      flipsToHuman: num(r.to_human),
      ...(labelled > 0
        ? { labelled: { events: labelled, ruleAccuracy: ratio(num(r.labelled_rule_ok), labelled), modelAccuracy: ratio(num(r.labelled_model_ok), labelled) } }
        : {}),
      // extras: ground truth = the request's final verdict
      humans, bots,
      agreementWithFinal: { model: ratio(num(r.final_agree_model), humans + bots), rule: ratio(num(r.final_agree_rule), humans + bots) },
      byMode,
    };
  });
}
