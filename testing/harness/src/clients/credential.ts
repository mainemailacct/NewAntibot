import { createHash, randomBytes } from "node:crypto";
import { request as httpsRequest } from "node:https";
import { request as httpRequest } from "node:http";
import { getServices } from "../services.js";
import type { CaseContext, ClientResult, LoginSummary, ProfileAvailability } from "../types.js";

/**
 * Credential-abuse clients (architecture 16.7). Both talk to an API: `POST {api}/v1/risk/login` with an API key
 * (scope `risk:write`, the operator's own site reporting its logins) or the platform login `POST {api}/v1/auth/login`
 * of an ISOLATED API (never the live stack). Usernames are random per case so counters of different cases never mix
 * and no real account is touched; "passwords" are random strings (risk API: only an opaque fingerprint is sent).
 */

type Pattern = "stuffing" | "spray";

interface Answer {
  status: number;
  json?: Record<string, unknown>;
}

function post(url: string, body: unknown, headers: Record<string, string>): Promise<Answer> {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const data = JSON.stringify(body);
    const req = (u.protocol === "https:" ? httpsRequest : httpRequest)(
      u,
      { method: "POST", headers: { "content-type": "application/json", "content-length": String(Buffer.byteLength(data)), ...headers }, rejectUnauthorized: false, timeout: 8000 } as Parameters<typeof httpsRequest>[1],
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => {
          let json: Record<string, unknown> | undefined;
          try {
            json = JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<string, unknown>;
          } catch {
            /* not JSON */
          }
          resolve({ status: res.statusCode ?? 0, json });
        });
        res.on("error", reject);
      },
    );
    req.on("timeout", () => req.destroy(new Error("timeout")));
    req.on("error", reject);
    req.end(data);
  });
}

/** Attempt plan: who tries which opaque password fingerprint, from which source address. */
export function attemptPlan(pattern: Pattern, tag: string, count: number, ips: string[]): { username: string; password: string; ip: string }[] {
  const out: { username: string; password: string; ip: string }[] = [];
  const sprayPw = `Winter${tag}!`;
  for (let i = 0; i < count; i++) {
    out.push({
      // stuffing: many leaked (user, password) pairs, a handful of source addresses; spray: ONE password over many accounts
      username: pattern === "spray" ? `acct-${tag}-${i}@victim.example` : `leak-${tag}-${i % 12}@victim.example`,
      password: pattern === "spray" ? sprayPw : `pw-${tag}-${i}-${randomBytes(3).toString("hex")}`,
      ip: ips[i % ips.length] ?? "198.51.100.10",
    });
  }
  return out;
}

const fingerprint = (tag: string, pw: string): string => createHash("sha256").update(`harness-pw-key|${tag}|${pw}`).digest("hex").slice(0, 16);

function summarize(target: LoginSummary["target"], answers: { action: "allow" | "challenge" | "block"; flags: string[] }[], accounts: number): LoginSummary {
  const flagged = answers.filter((a) => a.action !== "allow" || a.flags.length > 0);
  const tail = answers.slice(Math.floor((answers.length * 2) / 3));
  const rank = { allow: 0, challenge: 1, block: 2 } as const;
  const final = tail.reduce<"allow" | "challenge" | "block">((w, a) => (rank[a.action] > rank[w] ? a.action : w), "allow");
  const first = answers.findIndex((a) => a.action !== "allow" || a.flags.length > 0);
  return { target, attempts: answers.length, flagged: flagged.length, firstFlagAt: first >= 0 ? first + 1 : undefined, final, flags: [...new Set(flagged.flatMap((a) => a.flags))].sort(), accounts };
}

export interface CredentialOptions {
  pattern: Pattern;
  target: "risk" | "platform";
  attempts?: number;
}

export function probeCredential(target: "risk" | "platform"): ProfileAvailability {
  const api = getServices().api;
  if (!api) return { ok: false, reason: "no API given (--api <base> with --api-key <risk:write key>; platform login needs an ISOLATED API)" };
  if (target === "risk" && !api.key) return { ok: false, reason: "no API key (--api-key, scope risk:write)" };
  if (target === "platform" && !api.platformLogin) return { ok: false, reason: "platform login attacks need --api-platform-login on an isolated API (never the live stack)" };
  return { ok: true };
}

/** One credential-abuse run. The summary rides on `ClientResult.login`; the runner turns it into an attribution. */
export async function runCredential(ctx: CaseContext, o: CredentialOptions): Promise<ClientResult> {
  const started = Date.now();
  const api = ctx.services.api;
  if (!api) return { error: "no api configured" };
  const n = o.attempts ?? (o.pattern === "spray" ? 24 : 36);
  const tag = `${ctx.runId}${ctx.slug.slice(-3)}`;
  // one attacker address per case in the TEST-NET-2 range (documentation addresses, never routable)
  const idx = [...ctx.slug].reduce((s, c) => (s * 31 + c.charCodeAt(0)) >>> 0, 7);
  const ips = o.pattern === "spray" ? [1, 2, 3].map((k) => `198.51.100.${((idx + k * 17) % 250) + 2}`) : [`198.51.100.${(idx % 250) + 2}`];
  const plan = attemptPlan(o.pattern, tag, n, ips);
  const base = api.base.replace(/\/+$/, "").replace(/\/v1$/, "");
  const answers: { action: "allow" | "challenge" | "block"; flags: string[] }[] = [];
  try {
    for (const a of plan) {
      if (o.target === "risk") {
        const r = await post(`${base}/v1/risk/login`, { username: a.username, ip: a.ip, outcome: "failure", passwordFingerprint: fingerprint(tag, a.password), userAgent: "harness-credential-bot" }, { authorization: `Bearer ${api.key ?? ""}` });
        if (r.status === 429) answers.push({ action: "block", flags: ["rate_limited"] });
        else if (r.status !== 200) return { error: `risk/login answered ${r.status}`, durationMs: Date.now() - started };
        else answers.push({ action: ((r.json?.["action"] as string | undefined) ?? "allow") as "allow" | "challenge" | "block", flags: (r.json?.["flags"] as string[] | undefined) ?? [] });
      } else {
        const r = await post(`${base}/v1/auth/login`, { email: a.username, password: a.password }, { "x-ab-test-client-ip": a.ip });
        // invalid credentials are the expected answer (401); 429 / 423 = throttled or locked
        if (r.status === 429 || r.status === 423) answers.push({ action: "block", flags: [String(((r.json?.["error"] as { code?: string } | undefined)?.code) ?? "rate_limited")] });
        else answers.push({ action: "allow", flags: [] });
      }
      if (answers.filter((x) => x.action === "block").length >= 6) break; // blocked six times: a real attacker stops or rotates
    }
  } catch (e) {
    return { error: String((e as Error).message).slice(0, 160), durationMs: Date.now() - started };
  }
  const accounts = new Set(plan.slice(0, answers.length).map((p) => p.username)).size;
  return { login: summarize(o.target, answers, accounts), durationMs: Date.now() - started };
}
