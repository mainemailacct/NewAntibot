import type { SensorBootstrap, SensorPayload } from "@antibot/contracts";
import { b64, fromUtf8, unb64, utf8 } from "./util.js";

/** Wire envelope (contracts/schemas/sensor-envelope.schema.json). */
export type Envelope =
  | { v: 1; t: string; iv: string; ct: string }
  | { v: 1; t: string; enc: "none"; p: SensorPayload };

/** `tid` from the JSON part of a ticket (base64url(json).sig). Throws on a malformed ticket. */
export function ticketId(ticket: string): string {
  const j = JSON.parse(fromUtf8(unb64(ticket.split(".")[0] as string))) as { tid?: unknown };
  if (typeof j.tid !== "string" || !j.tid) throw new Error("ticket");
  return j.tid;
}

/** Parse the `ab-boot` data block. Throws when missing or malformed. */
export function parseBootstrap(text: string | null | undefined): SensorBootstrap {
  const b = JSON.parse(text || "") as SensorBootstrap;
  if (typeof b.t !== "string" || typeof b.k !== "string") throw new Error("bootstrap");
  return { t: b.t, k: b.k, s: typeof b.s === "string" && b.s ? b.s : null };
}

/**
 * Build the POST body. AES-256-GCM with the bootstrap key, AAD = tid, fresh 12-byte IV, ciphertext
 * includes the 16-byte tag. Without WebCrypto (`subtle` undefined) the `enc:"none"` form is used.
 * `iv` is injectable for test vectors only.
 */
/** Import the AES key early (in parallel with the probes). Resolves to null without WebCrypto or on failure. */
export function importEnvelopeKey(boot: SensorBootstrap, subtle: SubtleCrypto | undefined = typeof crypto !== "undefined" ? crypto.subtle : undefined): Promise<CryptoKey | null> {
  if (!subtle) return Promise.resolve(null);
  try {
    return subtle.importKey("raw", unb64(boot.k), "AES-GCM", false, ["encrypt"]).then((k) => k, () => null);
  } catch {
    return Promise.resolve(null);
  }
}

export async function buildEnvelope(
  payload: SensorPayload,
  boot: SensorBootstrap,
  opts: { subtle?: SubtleCrypto | undefined; iv?: Uint8Array<ArrayBuffer>; key?: Promise<CryptoKey | null> } = {},
): Promise<Envelope> {
  const subtle = "subtle" in opts ? opts.subtle : typeof crypto !== "undefined" ? crypto.subtle : undefined;
  if (!subtle) return { v: 1, t: boot.t, enc: "none", p: payload };
  try {
    const tid = ticketId(boot.t);
    const key = (opts.key ? await opts.key : null) ?? (await subtle.importKey("raw", unb64(boot.k), "AES-GCM", false, ["encrypt"]));
    const iv = opts.iv ?? crypto.getRandomValues(new Uint8Array(new ArrayBuffer(12)));
    const ct = await subtle.encrypt({ name: "AES-GCM", iv, additionalData: utf8(tid) }, key, utf8(JSON.stringify(payload)));
    return { v: 1, t: boot.t, iv: b64(iv), ct: b64(new Uint8Array(ct)) };
  } catch {
    return { v: 1, t: boot.t, enc: "none", p: payload };
  }
}
