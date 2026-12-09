import { z } from "zod";

export const LINK_STATUSES = ["active", "paused", "disabled", "disabled_abuse"] as const;
const url = z.string().min(1).max(2048);
const country = z.string().regex(/^[A-Z]{2}$/);

export const SENSOR_MODES = ["auto", "always", "adaptive", "off"] as const;
const signalId = z.string().min(1).max(128);

/** Signal overrides (architecture 15.7): per-signal weights in [-5, 5] and disabled signals, at most 50 of each. */
export const overridesSchema = z.object({
  weights: z
    .record(signalId, z.number().min(-5).max(5))
    .refine((o) => Object.keys(o).length <= 50, "at most 50 weight overrides")
    .optional(),
  disabled: z.array(signalId).max(50).optional(),
});

/** Click id / beacon tracking (architecture 16.6). The parameter name must not collide with the link's `appendParams`. */
export const CLICK_ID_PARAM_RE = /^[a-z][a-z0-9_]{1,31}$/;
export const trackingSchema = z.object({
  clickId: z.boolean().optional(),
  clickIdParam: z.string().regex(CLICK_ID_PARAM_RE).optional(),
  beacon: z.boolean().optional(),
});

export const protectionSchema = z.object({
  mode: z.enum(["strict", "balanced", "permissive"]).default("balanced"),
  /** Omitted on create: `pow` for strict/balanced, `invisible` for permissive (architecture 16.1). Omitted on update = keep the stored value. */
  challengeType: z.enum(["none", "invisible", "pow", "interactive", "captcha"]).optional(),
  botAction: z.enum(["decoy", "tarpit", "block", "notfound"]).default("decoy"),
  decoyUrl: url.nullish(),
  /** Sensor page mode. `auto` resolves by mode; `challengeType: none` forces the sensor off. Omitted on update = keep. */
  sensor: z.enum(SENSOR_MODES).optional(),
  /** Signal overrides, IDs validated against the signal catalogue. Omitted on update = keep. */
  overrides: overridesSchema.optional(),
});

export const targetingRuleSchema = z.object({
  id: z.string().min(1).max(64).optional(),
  priority: z.number().int().min(-1_000_000).max(1_000_000),
  match: z.object({
    countries: z.array(country).max(250).optional(),
    devices: z.array(z.enum(["mobile", "tablet", "desktop", "bot", "unknown"])).max(5).optional(),
    os: z
      .array(z.enum(["ios", "android", "windows", "macos", "linux", "chromeos", "other"]))
      .max(7)
      .optional(),
  }),
  destinationUrl: url,
});

export const geoFenceSchema = z.object({
  mode: z.enum(["allow", "deny"]),
  countries: z.array(country).max(250),
});

const appendParams = z
  .record(z.string().regex(/^[A-Za-z0-9_.\-[\]]{1,64}$/), z.string().max(512))
  .refine((o) => Object.keys(o).length <= 25, "too many params");

const common = {
  title: z.string().max(200),
  tags: z.array(z.string().min(1).max(40)).max(20),
  targeting: z.array(targetingRuleSchema).max(50),
  geoFence: geoFenceSchema.nullable(),
  expiresAt: z.string().datetime({ offset: true }).nullable(),
  clickCap: z.number().int().min(1).max(2_000_000_000).nullable(),
  paramMode: z.enum(["destination_wins", "incoming_wins", "drop_incoming"]),
  appendParams: appendParams.nullable(),
  fallbackUrl: url.nullable(),
};

export const linkCreateSchema = z.object({
  host: z.string().min(1).max(253).optional(),
  slug: z
    .string()
    .regex(/^[A-Za-z0-9_-]{3,64}$/)
    .optional(),
  destinationUrl: url,
  title: common.title.optional(),
  tags: common.tags.optional(),
  protection: protectionSchema.optional(),
  targeting: common.targeting.optional(),
  geoFence: common.geoFence.optional(),
  expiresAt: common.expiresAt.optional(),
  clickCap: common.clickCap.optional(),
  paramMode: common.paramMode.optional(),
  appendParams: common.appendParams.optional(),
  fallbackUrl: common.fallbackUrl.optional(),
  tracking: trackingSchema.optional(),
  canary: z.boolean().optional(),
});

export const linkUpdateSchema = z
  .object({
    destinationUrl: url,
    title: common.title,
    tags: common.tags,
    status: z.enum(LINK_STATUSES),
    protection: protectionSchema,
    targeting: common.targeting,
    geoFence: common.geoFence,
    expiresAt: common.expiresAt,
    clickCap: common.clickCap,
    paramMode: common.paramMode,
    appendParams: common.appendParams,
    fallbackUrl: common.fallbackUrl,
    tracking: trackingSchema,
    canary: z.boolean(),
  })
  .partial()
  .refine((o) => Object.keys(o).length > 0, "at least one property is required");

export const linkListQuery = z.object({
  status: z.enum(LINK_STATUSES).optional(),
  q: z.string().max(200).optional(),
  tag: z.string().max(40).optional(),
});

export const qrQuery = z.object({
  format: z.enum(["png", "svg"]).default("png"),
  size: z.coerce.number().int().min(64).max(2048).default(256),
});

export type Protection = {
  mode: "strict" | "balanced" | "permissive";
  challengeType: "none" | "invisible" | "pow" | "interactive" | "captcha";
  botAction: "decoy" | "tarpit" | "block" | "notfound";
  decoyUrl?: string | null;
  sensor?: (typeof SENSOR_MODES)[number];
  overrides?: { weights?: Record<string, number>; disabled?: string[] };
  /** M3 (architecture 16.6): stored inside the `protection` JSON (no table change), surfaced as top-level `tracking` / `canary`. */
  tracking?: Tracking;
  canary?: boolean;
};
export type Tracking = { clickId: boolean; clickIdParam: string; beacon: boolean };
export type TargetingRule = {
  id: string;
  priority: number;
  match: {
    countries?: string[];
    devices?: ("mobile" | "tablet" | "desktop" | "bot" | "unknown")[];
    os?: ("ios" | "android" | "windows" | "macos" | "linux" | "chromeos" | "other")[];
  };
  destinationUrl: string;
};
export type GeoFence = { mode: "allow" | "deny"; countries: string[] };
export type LinkCreateInput = z.infer<typeof linkCreateSchema>;
export type LinkUpdateInput = z.infer<typeof linkUpdateSchema>;
