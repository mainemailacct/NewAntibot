import type { CidRecord } from "@antibot/contracts";
import { cidKey } from "@antibot/contracts";
import type { FastifyPluginAsync } from "fastify";
import { randomUUID } from "node:crypto";
import { z } from "zod";
import { useServices } from "../../clickhouse/services.js";
import { verifyCidAny } from "../../lib/cid.js";
import { ApiError, unprocessable } from "../../lib/errors.js";

const bodySchema = z
  .object({
    clickId: z.string().min(3).max(512),
    value: z.number().min(0).max(1e12).optional(),
    currency: z.string().regex(/^[A-Z]{3}$/).optional(),
    conversionId: z.string().min(1).max(128).optional(),
    ts: z.string().datetime({ offset: true }).optional(),
  })
  .strict();

/** Idempotency marker so a re-posted `conversionId` is accepted without publishing again (the table also dedupes on its key). */
const seenKey = (org: string, rid: string, conv: string): string => `ab:conv:seen:${org}:${rid}:${conv}`;
const SEEN_TTL_S = 30 * 24 * 3600;

/**
 * `POST /v1/conversions` - server postback (architecture 16.6). The click id is verified with AB_TOKEN_KEY and must resolve to an
 * `ab:cid:{rid}` record of the caller's org; unknown, expired, forged or foreign ids are indistinguishable (422 `unknown_click_id`).
 * Publishes a `ConversionEvent` (source `postback`) on `ab.events.conversion.v1`; ingest writes it to `antibot.conversions`.
 */
const plugin: FastifyPluginAsync = async (app) => {
  const { nats } = useServices(app);
  const { redis } = app.ctx;
  const subject = app.config.AB_EVENTS_CONVERSION_SUBJECT;

  app.post("/conversions", { preHandler: [app.authenticate, app.requireRole("member")] }, async (req, reply) => {
    const body = bodySchema.parse(req.body);
    const rid = verifyCidAny([app.config.AB_TOKEN_KEY, app.config.AB_TOKEN_KEY_PREV], body.clickId);
    const raw = rid ? await redis.get(cidKey(rid)) : null;
    let rec: CidRecord | undefined;
    if (raw) {
      try {
        rec = JSON.parse(raw) as CidRecord;
      } catch {
        rec = undefined;
      }
    }
    if (!rid || !rec || rec.org !== req.auth.orgId) throw unprocessable("Unknown click id", "unknown_click_id");

    const conversionId = body.conversionId ?? rid;
    const seen = seenKey(req.auth.orgId, rid, conversionId);
    if ((await redis.exists(seen)) === 0) {
      const ts = body.ts ? new Date(body.ts) : new Date();
      const event = {
        event_id: randomUUID(),
        ts: ts.toISOString(),
        org_id: req.auth.orgId,
        link_id: rec.lid,
        request_id: rid,
        conversion_id: conversionId,
        value: body.value ?? 0,
        currency: body.currency ?? "",
        source: "postback",
      };
      try {
        const nc = await nats();
        await nc.jetstream().publish(subject, JSON.stringify(event));
      } catch (err) {
        req.log.error({ err }, "conversion publish failed");
        throw new ApiError(503, "unavailable", "Conversion pipeline unavailable");
      }
      await redis.set(seen, "1", "EX", SEEN_TTL_S);
    }
    return reply.code(202).send({ requestId: rid, conversionId });
  });
};

export default plugin;
