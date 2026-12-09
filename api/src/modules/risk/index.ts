import { hashIp } from "@antibot/contracts";
import type { FastifyPluginAsync } from "fastify";
import { randomUUID } from "node:crypto";
import { z } from "zod";
import { chDate, gapFill, type Interval } from "../../clickhouse/queries.js";
import { runMigrations } from "../../clickhouse/migrate.js";
import { useServices } from "../../clickhouse/services.js";
import { keyRateLimit } from "../../lib/api-keys.js";
import { ApiError, badRequest } from "../../lib/errors.js";
import { buildLoginEvent, loginEventPublisher, observeLogin, pwFingerprint, shortHash, userHash } from "../../lib/login-risk.js";

const bodySchema = z
  .object({
    username: z.string().min(1).max(320),
    ip: z.string().min(2).max(64).optional(),
    ipHash: z.string().regex(/^[A-Za-z0-9_-]{8,128}$/).optional(),
    outcome: z.enum(["attempt", "success", "failure"]),
    passwordFingerprint: z.string().min(1).max(128).optional(),
    deviceId: z.string().min(1).max(128).optional(),
    userAgent: z.string().max(512).optional(),
  })
  .strict();

const rangeSchema = z
  .object({ from: z.string().datetime({ offset: true }).optional(), to: z.string().datetime({ offset: true }).optional() })
  .transform((q, ctx) => {
    const to = q.to ? new Date(q.to) : new Date();
    const from = q.from ? new Date(q.from) : new Date(to.getTime() - 24 * 3600_000);
    if (from.getTime() >= to.getTime()) {
      ctx.addIssue({ code: "custom", message: "from must be before to", path: ["from"] });
      return z.NEVER;
    }
    if (to.getTime() - from.getTime() > 400 * 86400_000) {
      ctx.addIssue({ code: "custom", message: "range too large (max 400 days)", path: ["from"] });
      return z.NEVER;
    }
    return { from, to };
  });

const num = (v: unknown): number => Number(v ?? 0);

/**
 * Credential abuse for the operator's own logins (architecture 16.7).
 *
 * `POST /v1/risk/login` (API key scope `risk:write`): the username is HMAC'd per org on arrival (key derived from AB_SESSION_SECRET + org id),
 * `ip` is hashed with the shared ipHash function (or `ipHash` is taken as given), `passwordFingerprint` is an opaque operator-side keyed hash that is
 * HMAC'd again and truncated to 8 bytes; none of them is stored raw. The verdict comes from `lib/login-risk.ts` (flags stuffing / spray / velocity /
 * new_device, risk formula and thresholds documented there and in api/README.md) and a `LoginRiskEvent` is published on `ab.events.login.v1`.
 * `GET /v1/analytics/login-risk`: totals, flag counts and a time series of the org's `login_risk_events`.
 */
const plugin: FastifyPluginAsync = async (app) => {
  const { ch } = useServices(app);
  const { redis } = app.ctx;
  const publish = loginEventPublisher(app);
  const db = app.config.AB_CLICKHOUSE_DB;
  const secret = app.config.AB_SESSION_SECRET;
  let migrated: Promise<unknown> | undefined;
  const ready = (): Promise<unknown> => {
    migrated ??= runMigrations(ch, db).catch((err: unknown) => {
      migrated = undefined;
      throw err;
    });
    return migrated;
  };

  app.post(
    "/risk/login",
    { preHandler: [app.authenticate, app.requireRole("member")] },
    async (req, reply) => {
      const body = bodySchema.parse(req.body);
      if (!req.apiKey) {
        // API keys are limited per key by the auth plugin; session callers share one bucket per org.
        const retry = await keyRateLimit(redis, `risk:${req.auth.orgId}`, 1200);
        if (retry > 0) throw new ApiError(429, "rate_limited", "Too many requests", { retryAfterMs: retry });
      }
      const orgId = req.auth.orgId;
      let ipH: string;
      if (body.ip !== undefined) {
        try {
          ipH = hashIp(app.config.AB_IP_HASH_KEY, body.ip);
        } catch {
          throw badRequest("Invalid ip");
        }
      } else if (body.ipHash !== undefined) {
        ipH = body.ipHash;
      } else {
        throw badRequest("Supply ip or ipHash");
      }
      const uh = userHash(secret, orgId, body.username);
      const pwFp = body.passwordFingerprint !== undefined ? pwFingerprint(secret, orgId, body.passwordFingerprint) : undefined;
      const deviceHash = body.deviceId !== undefined ? shortHash(secret, orgId, "device", body.deviceId) : undefined;
      const uaHash = body.userAgent !== undefined ? shortHash(secret, orgId, "ua", body.userAgent) : undefined;
      const verdict = await observeLogin(redis, { scope: orgId, userHash: uh, ipHash: ipH, deviceHash, pwFp, outcome: body.outcome });
      const requestId = randomUUID();
      void publish(buildLoginEvent({ orgId, requestId, userHash: uh, ipHash: ipH, deviceHash, uaHash, pwFp, outcome: body.outcome }, verdict));
      return reply.send({ risk: verdict.risk, flags: verdict.flags, action: verdict.action, requestId });
    },
  );

  app.get("/analytics/login-risk", { preHandler: app.authenticate }, async (req) => {
    const q = rangeSchema.parse(req.query);
    await ready();
    const span = q.to.getTime() - q.from.getTime();
    const interval: Interval = span <= 2 * 86400_000 ? "hour" : "day";
    const fn = interval === "hour" ? "toStartOfHour" : "toStartOfDay";
    const params = { orgId: req.auth.orgId, from: chDate(q.from), to: chDate(q.to) };
    const where = `org_id = {orgId:String} AND ts >= {from:DateTime64(3, 'UTC')} AND ts < {to:DateTime64(3, 'UTC')}`;
    const run = async <T>(query: string): Promise<T[]> => {
      const rs = await ch.query({
        query,
        query_params: params,
        format: "JSONEachRow",
        clickhouse_settings: { output_format_json_quote_64bit_integers: 0 },
      });
      return rs.json<T>();
    };
    const [totals, flags, series] = await Promise.all([
      run<Record<string, unknown>>(
        `SELECT count() AS attempts, countIf(outcome = 'failure') AS failures, countIf(outcome = 'success') AS successes, ` +
          `countIf(action = 'challenge') AS challenged, countIf(action = 'block') AS blocked FROM ${db}.login_risk_events WHERE ${where}`,
      ),
      run<{ flag: string; count: number }>(
        `SELECT flag, count() AS count FROM ${db}.login_risk_events ARRAY JOIN flags AS flag WHERE ${where} GROUP BY flag ORDER BY count DESC, flag`,
      ),
      run<Record<string, unknown>>(
        `SELECT toUnixTimestamp(${fn}(ts, 'UTC')) AS t, count() AS attempts, countIf(outcome = 'failure') AS failures, countIf(action = 'block') AS blocked ` +
          `FROM ${db}.login_risk_events WHERE ${where} GROUP BY t ORDER BY t`,
      ),
    ]);
    const t = totals[0] ?? {};
    const points = series.map((r) => ({ t: num(r.t), attempts: num(r.attempts), failures: num(r.failures), blocked: num(r.blocked) }));
    const filled = gapFill(points, q.from, q.to, interval, (s) => ({ t: s, attempts: 0, failures: 0, blocked: 0 }));
    return {
      totals: {
        attempts: num(t.attempts), failures: num(t.failures), successes: num(t.successes), challenged: num(t.challenged), blocked: num(t.blocked),
      },
      flags: flags.map((f) => ({ flag: f.flag, count: num(f.count) })),
      series: filled.map((p) => ({ ts: new Date(p.t * 1000).toISOString(), attempts: p.attempts, failures: p.failures, blocked: p.blocked })),
    };
  });
};

export default plugin;
