import { randomUUID } from "node:crypto";
import { fetchDecisions, insecureGet } from "./http-util.js";
import type { Fixtures } from "./link-fixtures.js";
import type { LinkSpec } from "./link-fixtures.js";
import type { WhitelistResult } from "./report.js";

export interface WhitelistOptions {
  edgeBase: string;
  fixtures: Fixtures;
  runId: string;
  outcomeBase: string;
  orgId: string;
  /** Datacenter test IP to whitelist. */
  ip: string;
  thresholdMs?: number;
  pollMs?: number;
  /** Browser-like headers so only the IP differs. */
  headers: Record<string, string>;
  log: (m: string) => void;
}

/**
 * Whitelist propagation: add `ip` to the whitelist per the Redis contract (SADD, INCR version,
 * PUBLISH), then poll until a click from that IP is decided WHITELIST. Reports the elapsed time.
 */
export async function measureWhitelistPropagation(o: WhitelistOptions): Promise<WhitelistResult> {
  const thresholdMs = o.thresholdMs ?? 30000;
  const pollMs = o.pollMs ?? 500;
  const slug = `w${o.runId}${randomUUID().slice(0, 6)}`;
  const spec: LinkSpec = { slug, runId: o.runId, scenario: { id: "whitelist", mode: "balanced", challengeType: "invisible" }, outcomeBase: o.outcomeBase, orgId: o.orgId };
  const base: WhitelistResult = { ran: true, ip: undefined, thresholdMs };
  await o.fixtures.createLinks([spec]);
  await new Promise((r) => setTimeout(r, 300));
  const headers = { ...o.headers, "X-AB-Test-Client-IP": o.ip };
  const click = async (): Promise<string | undefined> => {
    await insecureGet(`${o.edgeBase}/${slug}`, headers, 8000).catch(() => undefined);
    const ds = await fetchDecisions(o.edgeBase, slug, 200);
    if (!ds || ds.length === 0) return undefined;
    return [...ds].sort((a, b) => (a.ts < b.ts ? -1 : 1)).at(-1)?.action;
  };
  try {
    const before = await click();
    if (before === undefined) return { ...base, note: "dev decisions unavailable; cannot observe WHITELIST action" };
    if (before === "WHITELIST") return { ...base, note: "IP was already whitelisted before the test; result not meaningful" };
    const t0 = Date.now();
    await o.fixtures.whitelistAdd(o.orgId, o.ip);
    for (;;) {
      await new Promise((r) => setTimeout(r, pollMs));
      const action = await click();
      const elapsed = Date.now() - t0;
      if (action === "WHITELIST") {
        o.log(`whitelist propagated in ${elapsed} ms`);
        return { ...base, propagationMs: elapsed, timedOut: elapsed > thresholdMs, note: `before: ${before}` };
      }
      if (elapsed > thresholdMs + 5000) return { ...base, timedOut: true, note: `last action ${action ?? "unknown"}` };
    }
  } finally {
    await o.fixtures.whitelistRemove(o.orgId, o.ip).catch(() => undefined);
  }
}
