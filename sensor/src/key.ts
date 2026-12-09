import type { SensorPayload } from "@antibot/contracts";
import { b64, utf8 } from "./util.js";

/** The payload `key` object (architecture 16.3). */
export type DeviceKeyProof = NonNullable<SensorPayload["key"]>;

const DB_NAME = "ab";
const STORE = "k";
const RECORD = "dk";
const SIG_DOMAIN = "ab-key-1|";
/** Hard budget for the whole key operation (IndexedDB can hang or be unavailable in private modes). */
export const KEY_BUDGET_MS = 50;

interface Stored {
  priv: CryptoKey;
  jwk: { kty: "EC"; crv: "P-256"; x: string; y: string };
  /** Cached key id (derived from `jwk`, recomputed when missing). */
  kid?: string;
}

const b64url = (bytes: Uint8Array): string => b64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

/** `kid` = first 22 chars of b64url(SHA-256(RFC 7638 thumbprint input)). */
export async function keyId(jwk: Stored["jwk"], subtle: SubtleCrypto): Promise<string> {
  const input = `{"crv":"${jwk.crv}","kty":"${jwk.kty}","x":"${jwk.x}","y":"${jwk.y}"}`;
  return b64url(new Uint8Array(await subtle.digest("SHA-256", utf8(input)))).slice(0, 22);
}

const wrap = <T>(r: IDBRequest<T>): Promise<T> =>
  new Promise((resolve, reject) => {
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error ?? new Error("idb"));
  });

function openDb(idb: IDBFactory): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = idb.open(DB_NAME, 1);
    req.onupgradeneeded = () => {
      if (!req.result.objectStoreNames.contains(STORE)) req.result.createObjectStore(STORE);
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error("idb"));
    req.onblocked = () => reject(new Error("blocked"));
  });
}

function valid(s: unknown): s is Stored {
  const r = s as Stored | undefined;
  return !!r && typeof r === "object" && !!r.priv && typeof r.priv === "object" && !!r.jwk && r.jwk.kty === "EC" && r.jwk.crv === "P-256" && typeof r.jwk.x === "string" && typeof r.jwk.y === "string";
}

async function loadOrCreate(idb: IDBFactory, subtle: SubtleCrypto): Promise<Stored> {
  const db = await openDb(idb);
  try {
    const get = (): Promise<unknown> => wrap(db.transaction(STORE, "readonly").objectStore(STORE).get(RECORD));
    const have = await get();
    if (valid(have)) return have;
    const pair = (await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"])) as CryptoKeyPair;
    const exp = (await subtle.exportKey("jwk", pair.publicKey)) as JsonWebKey;
    const jwk = { kty: "EC", crv: "P-256", x: String(exp.x), y: String(exp.y) } as const;
    const rec: Stored = { priv: pair.privateKey, jwk, kid: await keyId(jwk, subtle) };
    try {
      // `add` fails when another tab created a key meanwhile: then the stored one wins.
      await wrap(db.transaction(STORE, "readwrite").objectStore(STORE).add(rec, RECORD));
      return rec;
    } catch {
      const other = await get();
      if (valid(other)) return other;
      throw new Error("idb");
    }
  } finally {
    db.close();
  }
}

/**
 * Starts the key operation (no time limit, never rejects, resolves null on any failure): opens IndexedDB `ab`/`k`, creates the
 * non-extractable ECDSA P-256 pair on first use and signs `"ab-key-1|" + tid`. The collection starts it before the synchronous
 * probes so the IndexedDB round trips overlap with them.
 */
export function startDeviceKey(
  tid: string,
  env: { idb?: IDBFactory | undefined; subtle?: SubtleCrypto | undefined } = {
    idb: typeof indexedDB !== "undefined" ? indexedDB : undefined,
    subtle: typeof crypto !== "undefined" ? crypto.subtle : undefined,
  },
): Promise<DeviceKeyProof | null> {
  const { idb, subtle } = env;
  if (!idb || !subtle) return Promise.resolve(null);
  return (async (): Promise<DeviceKeyProof | null> => {
    const st = await loadOrCreate(idb, subtle);
    const [sigBuf, kid] = await Promise.all([subtle.sign({ name: "ECDSA", hash: "SHA-256" }, st.priv, utf8(SIG_DOMAIN + tid)), st.kid && st.kid.length === 22 ? Promise.resolve(st.kid) : keyId(st.jwk, subtle)]);
    const sig = new Uint8Array(sigBuf);
    if (sig.length !== 64) return null;
    return { kid, jwk: { ...st.jwk }, sig: b64url(sig) };
  })().catch(() => null);
}

/**
 * Per-profile device key (architecture 16.3) within a hard budget: resolves to null (key absent = neutral, never an error) when
 * IndexedDB / WebCrypto are unavailable or the operation does not finish within `budgetMs`. Work that outlives the budget (a
 * first-ever key generation) still completes in the background so the next visit finds the key.
 */
export function deviceKey(tid: string, budgetMs: number = KEY_BUDGET_MS, env?: { idb?: IDBFactory | undefined; subtle?: SubtleCrypto | undefined }): Promise<DeviceKeyProof | null> {
  const op = startDeviceKey(tid, env);
  return new Promise<DeviceKeyProof | null>((resolve) => {
    const timer = setTimeout(() => resolve(null), budgetMs);
    void op.then((v) => {
      clearTimeout(timer);
      resolve(v);
    });
  });
}
