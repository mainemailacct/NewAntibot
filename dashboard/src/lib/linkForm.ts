import type { BotAction, ChallengeType, Link, LinkCreate, LinkStatus, LinkUpdate, Mode, ParamMode, ProtectionOverrides, SensorMode, TargetingRule } from "./types";
import { validateCountryCode, validateRule, validateSlug, validateUrl } from "./validation";

export interface WeightOverride {
  id: string;
  /** Kept as text while editing; validated by validateOverrides(). */
  weight: string;
}

export const MAX_OVERRIDES = 50;
export const WEIGHT_MIN = -5;
export const WEIGHT_MAX = 5;

export interface ParamPair {
  key: string;
  value: string;
}

/** Editable form state; inputs are strings, converted by toPayload(). */
export interface LinkFormValues {
  /** Create-only: "" picks the organisation's default host. Ignored (and not sent) when editing. */
  host: string;
  slug: string;
  destinationUrl: string;
  title: string;
  tags: string;
  status: LinkStatus;
  mode: Mode;
  challengeType: ChallengeType;
  botAction: BotAction;
  decoyUrl: string;
  sensor: SensorMode;
  overrideWeights: WeightOverride[];
  overrideDisabled: string[];
  targeting: TargetingRule[];
  geoEnabled: boolean;
  geoMode: "allow" | "deny";
  geoCountries: string[];
  expiresAt: string; // datetime-local
  clickCap: string;
  paramMode: ParamMode;
  appendParams: ParamPair[];
  fallbackUrl: string;
  /** Tracking (architecture 16.6): click id on redirects, its parameter name, landing-page beacon. */
  clickId: boolean;
  clickIdParam: string;
  beacon: boolean;
  /** Canary link: every request-phase click is treated as a bot. */
  canary: boolean;
}

export type FormErrors = Partial<Record<keyof LinkFormValues | "targeting" | "appendParams" | "overrides", string>>;

export const DEFAULT_CLICK_ID_PARAM = "ab_cid";
const CLICK_ID_PARAM_RE = /^[a-z][a-z0-9_]{1,31}$/;

/** The challenge type the API applies to a new link without one: `pow` for strict/balanced, `invisible` for permissive. */
export function defaultChallengeFor(mode: Mode): ChallengeType {
  return mode === "permissive" ? "invisible" : "pow";
}

/** Validates the click id parameter name (same pattern as the API). */
export function validateClickIdParam(v: string): string | null {
  const s = v.trim();
  if (!s) return null; // default ab_cid
  if (!CLICK_ID_PARAM_RE.test(s)) return "2-32 characters: lowercase letters, digits or underscore, starting with a letter";
  return null;
}

export const defaultValues: LinkFormValues = {
  host: "",
  slug: "",
  destinationUrl: "",
  title: "",
  tags: "",
  status: "active",
  mode: "balanced",
  challengeType: "pow",
  botAction: "decoy",
  decoyUrl: "",
  sensor: "auto",
  overrideWeights: [],
  overrideDisabled: [],
  targeting: [],
  geoEnabled: false,
  geoMode: "allow",
  geoCountries: [],
  expiresAt: "",
  clickCap: "",
  paramMode: "destination_wins",
  appendParams: [],
  fallbackUrl: "",
  clickId: false,
  clickIdParam: DEFAULT_CLICK_ID_PARAM,
  beacon: false,
  canary: false,
};

function toLocalInput(iso: string | null | undefined): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
}

export function fromLink(l: Link): LinkFormValues {
  return {
    host: l.host === "_default" ? "" : l.host,
    slug: l.slug,
    destinationUrl: l.destinationUrl,
    title: l.title,
    tags: l.tags.join(", "),
    status: l.status,
    mode: l.protection.mode,
    challengeType: l.protection.challengeType,
    botAction: l.protection.botAction,
    decoyUrl: l.protection.decoyUrl ?? "",
    sensor: l.protection.sensor ?? "auto",
    overrideWeights: Object.entries(l.protection.overrides?.weights ?? {}).map(([id, w]) => ({ id, weight: String(w) })),
    overrideDisabled: [...(l.protection.overrides?.disabled ?? [])],
    targeting: l.targeting.map((r) => ({ ...r, match: { ...r.match } })),
    geoEnabled: !!l.geoFence,
    geoMode: l.geoFence?.mode ?? "allow",
    geoCountries: l.geoFence?.countries ?? [],
    expiresAt: toLocalInput(l.expiresAt),
    clickCap: l.clickCap ? String(l.clickCap) : "",
    paramMode: l.paramMode,
    appendParams: Object.entries(l.appendParams ?? {}).map(([key, value]) => ({ key, value })),
    fallbackUrl: l.fallbackUrl ?? "",
    clickId: l.tracking?.clickId ?? false,
    clickIdParam: l.tracking?.clickIdParam ?? DEFAULT_CLICK_ID_PARAM,
    beacon: l.tracking?.beacon ?? false,
    canary: l.canary ?? false,
  };
}

export function parseTags(s: string): string[] {
  return [...new Set(s.split(",").map((t) => t.trim()).filter(Boolean))];
}

/** Validates the signal override editor state; returns a message or null. */
export function validateOverrides(v: Pick<LinkFormValues, "overrideWeights" | "overrideDisabled">): string | null {
  const ids = v.overrideWeights.map((w) => w.id);
  if (new Set(ids).size !== ids.length) return "Each signal can have only one weight override";
  if (v.overrideWeights.length > MAX_OVERRIDES) return `At most ${MAX_OVERRIDES} weight overrides`;
  if (v.overrideDisabled.length > MAX_OVERRIDES) return `At most ${MAX_OVERRIDES} disabled signals`;
  for (const w of v.overrideWeights) {
    const n = Number(w.weight);
    if (w.weight.trim() === "" || !Number.isFinite(n)) return `Weight for ${w.id} must be a number`;
    if (n < WEIGHT_MIN || n > WEIGHT_MAX) return `Weight for ${w.id} must be between ${WEIGHT_MIN} and ${WEIGHT_MAX}`;
  }
  const dis = new Set(v.overrideDisabled);
  const both = ids.find((id) => dis.has(id));
  if (both) return `${both} is disabled, so it cannot also have a weight`;
  return null;
}

export function validateLinkForm(v: LinkFormValues, opts: { creating: boolean }): FormErrors {
  const e: FormErrors = {};
  const dest = validateUrl(v.destinationUrl, { required: true });
  if (dest) e.destinationUrl = dest;
  if (opts.creating) {
    const s = validateSlug(v.slug);
    if (s) e.slug = s;
  }
  const decoy = validateUrl(v.decoyUrl);
  if (decoy) e.decoyUrl = decoy;
  const fb = validateUrl(v.fallbackUrl);
  if (fb) e.fallbackUrl = fb;
  if (v.clickCap.trim()) {
    const n = Number(v.clickCap);
    if (!Number.isInteger(n) || n < 1) e.clickCap = "Enter a whole number of at least 1";
  }
  if (v.expiresAt && Number.isNaN(new Date(v.expiresAt).getTime())) e.expiresAt = "Enter a valid date and time";
  if (v.geoEnabled && v.geoCountries.length === 0) e.geoCountries = "Select at least one country";
  if (v.geoCountries.some((c) => !validateCountryCode(c))) e.geoCountries = "Country codes must be two capital letters";
  for (const r of v.targeting) {
    const re = validateRule(r);
    if (re) {
      e.targeting = re;
      break;
    }
  }
  const cp = validateClickIdParam(v.clickIdParam);
  if (cp) e.clickIdParam = cp;
  else if ((v.clickId || v.beacon) && v.appendParams.some((p) => p.key.trim().toLowerCase() === (v.clickIdParam.trim() || DEFAULT_CLICK_ID_PARAM))) {
    e.clickIdParam = "This name is also used by an appended parameter. Choose another name.";
  }
  const ov = validateOverrides(v);
  if (ov) e.overrides = ov;
  const keys = v.appendParams.map((p) => p.key.trim());
  if (v.appendParams.some((p) => !p.key.trim())) e.appendParams = "Every parameter needs a name";
  else if (new Set(keys).size !== keys.length) e.appendParams = "Parameter names must be unique";
  return e;
}

/** `{}` clears overrides on update (omitted keeps them). */
export function toOverrides(v: Pick<LinkFormValues, "overrideWeights" | "overrideDisabled">): ProtectionOverrides {
  const out: ProtectionOverrides = {};
  if (v.overrideWeights.length > 0) out.weights = Object.fromEntries(v.overrideWeights.map((w) => [w.id, Number(w.weight)]));
  if (v.overrideDisabled.length > 0) out.disabled = v.overrideDisabled;
  return out;
}

export function toPayload(v: LinkFormValues): LinkUpdate {
  const params: Record<string, string> = {};
  for (const p of v.appendParams) if (p.key.trim()) params[p.key.trim()] = p.value;
  return {
    destinationUrl: v.destinationUrl.trim(),
    title: v.title.trim(),
    tags: parseTags(v.tags),
    status: v.status,
    protection: {
      mode: v.mode,
      challengeType: v.challengeType,
      botAction: v.botAction,
      decoyUrl: v.decoyUrl.trim() || null,
      sensor: v.sensor,
      overrides: toOverrides(v),
    },
    targeting: v.targeting,
    geoFence: v.geoEnabled ? { mode: v.geoMode, countries: v.geoCountries } : null,
    expiresAt: v.expiresAt ? new Date(v.expiresAt).toISOString() : null,
    clickCap: v.clickCap.trim() ? Number(v.clickCap) : null,
    paramMode: v.paramMode,
    appendParams: Object.keys(params).length > 0 ? params : null,
    fallbackUrl: v.fallbackUrl.trim() || null,
    tracking: { clickId: v.clickId, clickIdParam: v.clickIdParam.trim() || DEFAULT_CLICK_ID_PARAM, beacon: v.beacon },
    canary: v.canary,
  };
}

export function toCreatePayload(v: LinkFormValues): LinkCreate {
  const { status: _status, ...rest } = toPayload(v);
  const body: LinkCreate = { ...rest, destinationUrl: v.destinationUrl.trim() };
  if (v.slug.trim()) body.slug = v.slug.trim();
  if (v.host.trim()) body.host = v.host.trim();
  return body;
}
