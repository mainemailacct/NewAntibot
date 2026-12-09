import type { SensorPayload } from "./types.js";

/** Decoded payload cap from the contract (M3: 32 KB, with l6, key and vm). */
export const MAX_PAYLOAD_BYTES = 32 * 1024;

/** String length caps per field (schema maxLength); keys qualified by their parent where the schema differs. */
const STR_CAPS: Record<string, number> = {
  renderer: 512, ua: 512, vendor: 256, "webgpu.vendor": 128, arch: 128, autoGlobals: 96, nativeTamper: 96,
  tz: 64, lang: 32, langs: 32, publicIps: 64, platform: 64, "uaData.platform": 32, brand: 64, version: 32,
  permNotif: 16, permQuery: 16, visibility: 16, pointer: 16, gamut: 16, build: 64,
  kid: 22, sig: 86, x: 43, y: 43, kty: 8, crv: 8, firstType: 24, types: 24,
};
const ARRAY_CAPS: Record<string, number> = { found: 128, langs: 16, publicIps: 8, rtt: 8, brands: 16, err: 32, types: 16, centerDist: 10, dwellMs: 10 };

function clean(v: unknown, key: string, depth: number, parent = ""): unknown {
  if (v === null || v === undefined || depth > 6) return undefined;
  switch (typeof v) {
    case "string":
      return v.slice(0, STR_CAPS[parent + "." + key] ?? STR_CAPS[key] ?? 64);
    case "number":
      return Number.isFinite(v) ? Math.round(v * 1000) / 1000 : undefined;
    case "boolean":
      return v;
    case "object": {
      if (Array.isArray(v)) {
        const cap = ARRAY_CAPS[key] ?? 32;
        const out: unknown[] = [];
        for (const item of v.slice(0, cap)) {
          const c = clean(item, key, depth + 1, parent);
          if (c !== undefined) out.push(c);
        }
        return out;
      }
      const out: Record<string, unknown> = {};
      for (const k of Object.keys(v as object)) {
        const c = clean((v as Record<string, unknown>)[k], k, depth + 1, key);
        if (c !== undefined) out[k] = c;
      }
      return out;
    }
    default:
      return undefined;
  }
}

/**
 * Shape a raw collected payload for the wire: drop non-finite numbers/undefined, cap string and array
 * lengths to the schema limits and keep the encoded size under 32 KB (dropping the largest optional
 * lists first). Pure; never throws.
 */
export function shapePayload(raw: SensorPayload): SensorPayload {
  const p = (clean(raw, "", 0, "") ?? { v: 1 }) as SensorPayload;
  p.v = 1;
  const size = (): number => new TextEncoder().encode(JSON.stringify(p)).length;
  if (size() > MAX_PAYLOAD_BYTES && p.l4?.fonts) delete p.l4.fonts.found;
  if (size() > MAX_PAYLOAD_BYTES && p.l5) delete p.l5.ua;
  if (size() > MAX_PAYLOAD_BYTES) return { v: 1, build: p.build, dur: p.dur, err: ["payload:toolarge"] };
  return p;
}
