import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign as edSign, verify as edVerify, type KeyObject } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:https";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import selfsigned from "selfsigned";
import type { BotAuthAgent } from "../types.js";

/**
 * Web Bot Auth (architecture 16.3, RFC 9421 HTTP Message Signatures + `Signature-Agent` + tag `web-bot-auth`):
 * Ed25519 signing of `@authority` + `signature-agent`, a local HTTPS key-directory server and the matching verifier
 * (used by the mock edge and the unit tests).
 *
 * Edge env needed to run the profiles against the real edge (documented in the README):
 *   AB_BOTAUTH_TRUSTED=<trusted agent host:port>      (scenario m3-balanced-botauth-on; unset for -off)
 *   AB_BOTAUTH_FETCH=1                                 (default)
 *   SSL_CERT_FILE=<harness .cache/botauth/ca.pem>      (the dev CA of the key-directory server; trusted only inside the edge process)
 * No certificate-store or firewall change is needed: the CA is a file the edge process is pointed at.
 */

export const DIRECTORY_PATH = "/.well-known/http-message-signatures-directory";
export const SIG_LABEL = "sig1";

const b64 = (b: Buffer | Uint8Array): string => Buffer.from(b).toString("base64");
const b64u = (b: Buffer | Uint8Array): string => Buffer.from(b).toString("base64url");

export interface AgentKey {
  privateKey: KeyObject;
  /** Public JWK `{kty:"OKP", crv:"Ed25519", x}`. */
  jwk: { kty: "OKP"; crv: "Ed25519"; x: string };
  /** RFC 7638 thumbprint (the keyid). */
  keyid: string;
}

/** RFC 7638 thumbprint of an OKP key: SHA-256 over the lexicographically ordered members. */
export function thumbprint(jwk: { crv: string; kty: string; x: string }): string {
  return b64u(createHash("sha256").update(`{"crv":"${jwk.crv}","kty":"${jwk.kty}","x":"${jwk.x}"}`).digest());
}

export function newAgentKey(): AgentKey {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const j = publicKey.export({ format: "jwk" }) as { x: string };
  const jwk = { kty: "OKP" as const, crv: "Ed25519" as const, x: j.x };
  return { privateKey, jwk, keyid: thumbprint(jwk) };
}

export interface SigParams {
  created: number;
  expires: number;
  keyid: string;
  nonce?: string;
}

/** The covered components of every harness signature: `@authority` and `signature-agent` (16.3: at least @authority). */
export const COVERED = ['"@authority"', '"signature-agent"'] as const;

/** RFC 9421 signature parameters string (the value after `sig1=`). */
export function signatureParams(p: SigParams, covered: readonly string[] = COVERED): string {
  return `(${covered.join(" ")});created=${p.created};keyid="${p.keyid}";alg="ed25519";expires=${p.expires}${p.nonce ? `;nonce="${p.nonce}"` : ""};tag="web-bot-auth"`;
}

/** RFC 9421 section 2.5 signature base for the given (already resolved) component values. */
export function signatureBase(components: { name: string; value: string }[], params: string): string {
  return [...components.map((c) => `"${c.name}": ${c.value}`), `"@signature-params": ${params}`].join("\n");
}

/** `Signature-Agent` structured-field string value for an origin. */
export const signatureAgentHeader = (origin: string): string => `"${origin}"`;

export interface SignedHeaders {
  "Signature-Agent": string;
  "Signature-Input": string;
  Signature: string;
}

/** Sign a request to `authority` (the Host the client connects to, e.g. `localhost:8443`). */
export function signRequest(key: AgentKey, origin: string, authority: string, opts: { created?: number; expires?: number; signWith?: KeyObject } = {}): SignedHeaders {
  const created = opts.created ?? Math.floor(Date.now() / 1000);
  const expires = opts.expires ?? created + 300;
  const agent = signatureAgentHeader(origin);
  const params = signatureParams({ created, expires, keyid: key.keyid, nonce: b64u(randomBytes(12)) });
  const base = signatureBase([{ name: "@authority", value: authority.toLowerCase() }, { name: "signature-agent", value: agent }], params);
  const sig = edSign(null, Buffer.from(base, "utf8"), opts.signWith ?? key.privateKey);
  return { "Signature-Agent": agent, "Signature-Input": `${SIG_LABEL}=${params}`, Signature: `${SIG_LABEL}=:${b64(sig)}:` };
}

export interface VerifyInput {
  authority: string;
  signatureAgent?: string;
  signatureInput?: string;
  signature?: string;
  /** JWKS of the agent's key directory. */
  keys: { kty?: string; crv?: string; x?: string }[];
  now?: number;
}

export type VerifyResult = { ok: true; agent: string; keyid: string } | { ok: false; reason: string };

/** Verifier mirroring architecture 16.3: Ed25519, `web-bot-auth` tag, created/expires within +-60 s, covers @authority. */
export function verifyRequest(v: VerifyInput): VerifyResult {
  const m = /^([A-Za-z0-9_-]+)=(\(.*)$/.exec(v.signatureInput ?? "");
  const sm = /^([A-Za-z0-9_-]+)=:([A-Za-z0-9+/=]+):$/.exec(v.signature ?? "");
  if (!m || !sm || m[1] !== sm[1]) return { ok: false, reason: "malformed" };
  const params = m[2] as string;
  const covered = /^\(([^)]*)\)/.exec(params)?.[1]?.split(/\s+/).filter(Boolean) ?? [];
  if (!covered.includes('"@authority"')) return { ok: false, reason: "authority not covered" };
  if (!/;tag="web-bot-auth"/.test(params)) return { ok: false, reason: "tag" };
  const created = Number(/;created=(\d+)/.exec(params)?.[1]);
  const expires = Number(/;expires=(\d+)/.exec(params)?.[1] ?? created + 300);
  const keyid = /;keyid="([^"]+)"/.exec(params)?.[1] ?? "";
  const now = Math.floor((v.now ?? Date.now()) / 1000);
  if (!Number.isFinite(created) || created > now + 60 || expires < now - 60) return { ok: false, reason: "time" };
  const comps: { name: string; value: string }[] = [];
  for (const c of covered) {
    const name = c.replace(/"/g, "");
    if (name === "@authority") comps.push({ name, value: v.authority.toLowerCase() });
    else if (name === "signature-agent" && v.signatureAgent) comps.push({ name, value: v.signatureAgent });
    else return { ok: false, reason: `component ${name}` };
  }
  const base = signatureBase(comps, params);
  for (const k of v.keys) {
    if (k.kty !== "OKP" || k.crv !== "Ed25519" || !k.x) continue;
    if (keyid && thumbprint({ crv: k.crv, kty: k.kty, x: k.x }) !== keyid) continue;
    try {
      const pub = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: k.x }, format: "jwk" });
      if (edVerify(null, Buffer.from(base, "utf8"), pub, Buffer.from(sm[2] as string, "base64"))) {
        return { ok: true, agent: (v.signatureAgent ?? "").replace(/^"|"$/g, ""), keyid };
      }
    } catch {
      /* try the next key */
    }
  }
  return { ok: false, reason: "signature" };
}

/** The agent host (`host[:port]`) of a Signature-Agent value. */
export function agentHost(signatureAgent: string | undefined): string | undefined {
  const s = (signatureAgent ?? "").replace(/^"|"$/g, "");
  try {
    return new URL(s).host.toLowerCase();
  } catch {
    return undefined;
  }
}

// ---------------- key-directory server (own self-signed CA-less cert, cached so the edge can trust it once) ----------------

export interface DirectoryTls {
  key: string;
  cert: string;
  certPath: string;
}

/** Create (or load) the self-signed certificate of the key-directory servers under `<root>/.cache/botauth/`. */
export async function loadDirectoryTls(root: string, hosts: string[] = ["localhost", "host.docker.internal"]): Promise<DirectoryTls> {
  const dir = join(root, ".cache", "botauth");
  const keyPath = join(dir, "key.pem");
  const certPath = join(dir, "ca.pem");
  if (existsSync(keyPath) && existsSync(certPath)) {
    const cert = readFileSync(certPath, "utf8");
    if (/BEGIN CERTIFICATE/.test(cert)) return { key: readFileSync(keyPath, "utf8"), cert, certPath };
  }
  mkdirSync(dir, { recursive: true });
  const pems = await selfsigned.generate([{ name: "commonName", value: "antibot-harness-botauth" }], {
    days: 30,
    keySize: 2048,
    algorithm: "sha256",
    extensions: [
      { name: "basicConstraints", cA: true },
      { name: "subjectAltName", altNames: [...hosts.map((h) => ({ type: 2, value: h })), { type: 7, ip: "127.0.0.1" }] },
    ],
  });
  writeFileSync(keyPath, pems.private);
  writeFileSync(certPath, pems.cert);
  return { key: pems.private, cert: pems.cert, certPath };
}

export interface DirectoryServer {
  /** `host:port` for Signature-Agent / AB_BOTAUTH_TRUSTED. */
  host: string;
  port: number;
  agent: BotAuthAgent;
  /** Number of directory GETs served (the edge fetches in the background). */
  fetches: () => number;
  close(): Promise<void>;
}

/**
 * Serve `/.well-known/http-message-signatures-directory` (JWKS, `Cache-Control: max-age=300`) over HTTPS for one agent
 * key. `publicHost` is the host name the edge uses to reach the harness (`localhost`, `host.docker.internal`).
 */
export async function startDirectory(opts: { tls: DirectoryTls; port: number; publicHost: string; bind?: string; agentName?: string }): Promise<DirectoryServer> {
  const key = newAgentKey();
  const wrong = newAgentKey();
  let n = 0;
  const server: Server = createServer({ key: opts.tls.key, cert: opts.tls.cert }, (req, res) => {
    if (req.url?.split("?")[0] === DIRECTORY_PATH) {
      n++;
      res.writeHead(200, { "content-type": "application/http-message-signatures-directory+json", "cache-control": "max-age=300" });
      res.end(JSON.stringify({ keys: [key.jwk] }));
      return;
    }
    res.writeHead(404).end("not found");
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(opts.port, opts.bind ?? "0.0.0.0", resolve);
  });
  const port = (server.address() as AddressInfo).port;
  // agentName: advertise a port-less DNS name (the hardened edge rejects `host:port` agent hosts; its directory cache is then seeded for that name)
  const host = opts.agentName ?? `${opts.publicHost}:${port}`;
  const origin = `https://${host}`;
  const agent: BotAuthAgent = {
    host,
    origin,
    keyid: key.keyid,
    sign: (authority, o) => signRequest(key, origin, authority, { created: o?.created, expires: o?.expires, signWith: o?.wrongKey ? wrong.privateKey : undefined }) as unknown as Record<string, string>,
  };
  return {
    host,
    port,
    agent,
    fetches: () => n,
    close: () =>
      new Promise((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

/** Key from PKCS8 DER base64 (used by the RFC 9421 test vector). */
export function privateKeyFromPkcs8(b64der: string): KeyObject {
  return createPrivateKey({ key: Buffer.from(b64der, "base64"), format: "der", type: "pkcs8" });
}
