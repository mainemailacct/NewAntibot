import { z } from "zod";
import { DIMENSIONS, INTERVAL_MS, type Dimension, type Interval } from "../../clickhouse/queries.js";

const MAX_RANGE_MS = 400 * 24 * 3600_000;
const iso = z.string().datetime({ offset: true });

const range = z.object({
  from: iso.optional(),
  to: iso.optional(),
  linkId: z.string().min(1).max(128).optional(),
});

/** Resolve defaults (last 24 h) and validate the window. */
function resolve<T extends { from?: string; to?: string }>(q: T, ctx: z.RefinementCtx, now = new Date()) {
  const to = q.to ? new Date(q.to) : now;
  const from = q.from ? new Date(q.from) : new Date(to.getTime() - 24 * 3600_000);
  if (from.getTime() >= to.getTime()) {
    ctx.addIssue({ code: "custom", message: "from must be before to", path: ["from"] });
    return z.NEVER;
  }
  if (to.getTime() - from.getTime() > MAX_RANGE_MS) {
    ctx.addIssue({ code: "custom", message: "range too large (max 400 days)", path: ["from"] });
    return z.NEVER;
  }
  return { from, to };
}

export const overviewQuerySchema = range.transform((q, ctx) => ({ ...q, ...resolve(q, ctx) }));

const interval = z.enum(["minute", "hour", "day"]);
const MAX_POINTS = 5000;
export const timeseriesQuerySchema = range
  .extend({ interval })
  .transform((q, ctx) => {
    const r = resolve(q, ctx);
    if (r === z.NEVER) return z.NEVER;
    const points = (r.to.getTime() - r.from.getTime()) / INTERVAL_MS[q.interval as Interval];
    if (points > MAX_POINTS) {
      ctx.addIssue({ code: "custom", message: `too many buckets (max ${MAX_POINTS}); use a coarser interval`, path: ["interval"] });
      return z.NEVER;
    }
    return { ...q, ...r };
  });

const dimension = z.enum(Object.keys(DIMENSIONS) as [Dimension, ...Dimension[]]);
export const breakdownQuerySchema = range
  .extend({ dimension })
  .transform((q, ctx) => ({ ...q, ...resolve(q, ctx) }));

/** `GET /analytics/conversions`: without `from` the lookback is 30 days (bounds the join). */
export const conversionsQuerySchema = range.transform((q, ctx) => {
  const to = q.to ? new Date(q.to) : new Date();
  const from = q.from ? new Date(q.from) : new Date(to.getTime() - 30 * 24 * 3600_000);
  return { ...q, ...resolve({ from: from.toISOString(), to: to.toISOString() }, ctx) };
});

export const signalsQuerySchema = range.transform((q, ctx) => ({ ...q, ...resolve(q, ctx) }));

export const labelCreateSchema = z
  .object({
    requestId: z.string().min(1).max(128),
    label: z.enum(["human", "bot"]),
    note: z.string().max(1000).optional(),
    /** `harness` = dev-only ground truth from the test harness (AB_ENV=dev and an API key with scope `labels:harness`). */
    source: z.enum(["manual", "harness"]).default("manual"),
  })
  .strict();

export const decisionsQuerySchema = z.object({
  from: iso.optional(),
  to: iso.optional(),
  linkId: z.string().min(1).max(128).optional(),
  action: z.enum(["ALLOW", "CHALLENGE", "BLOCK", "DECEIVE", "WHITELIST", "NONE"]).optional(),
  category: z.string().min(1).max(64).optional(),
  limit: z.coerce.number().int().min(1).max(200).default(50),
  cursor: z.string().max(200).optional(),
}).transform((q) => ({ ...q, from: q.from ? new Date(q.from) : undefined, to: q.to ? new Date(q.to) : undefined }));

export const exportQuerySchema = range
  .extend({ format: z.enum(["csv", "json"]) })
  .transform((q, ctx) => ({ ...q, ...resolve(q, ctx) }));
