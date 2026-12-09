import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { IP_ENTRIES, type IpEntry } from "./ip-data.js";

/** A resolved IP profile: rotating list of IPs plus provenance notes. */
export interface IpProfile {
  id: string;
  entry: IpEntry;
  ips: string[];
  source: string;
}

/** Deterministic pick: iteration i uses ips[i mod len]. */
export function pickIp(p: IpProfile, iteration: number): string {
  const ip = p.ips[iteration % p.ips.length];
  if (!ip) throw new Error(`ip profile ${p.id} has no IPs`);
  return ip;
}

/** Read the first IPv4 lines from data/feeds/tor*.txt (one IP per line, # comments). */
export function readTorFeed(dataDir: string, limit = 5): string[] {
  const dir = join(dataDir, "feeds");
  if (!existsSync(dir)) return [];
  const out: string[] = [];
  for (const f of readdirSync(dir).filter((x) => /^tor.*\.txt$/i.test(x)).sort()) {
    for (const line of readFileSync(join(dir, f), "utf8").split(/\r?\n/)) {
      const t = line.trim();
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(t)) out.push(t);
      if (out.length >= limit) return out;
    }
  }
  return out;
}

type AsnLookup = (ip: string) => string | undefined;

async function openAsn(dataDir: string): Promise<AsnLookup | undefined> {
  const file = join(dataDir, "dbip-asn-lite.mmdb");
  if (!existsSync(file)) return undefined;
  try {
    const { open } = await import("maxmind");
    const r = await open(file);
    return (ip) => (r.get(ip) as { autonomous_system_organization?: string } | null)?.autonomous_system_organization;
  } catch {
    return undefined;
  }
}

/**
 * Resolve every IP profile. When `dbip-asn-lite.mmdb` exists, residential/mobile candidate IPs are
 * kept only if the ASN organisation matches the expected ISP; otherwise the documented fallback
 * list (ip-data.ts) is used. Tor IPs come from data/feeds/tor*.txt when present.
 */
export async function resolveIpProfiles(dataDir: string): Promise<Map<string, IpProfile>> {
  const asn = await openAsn(dataDir);
  const tor = readTorFeed(dataDir);
  const out = new Map<string, IpProfile>();
  for (const [id, entry] of Object.entries(IP_ENTRIES)) {
    let ips = entry.ips;
    let source = "documented fallback list";
    if (id === "tor" && tor.length) {
      ips = tor;
      source = "data/feeds/tor*.txt";
    } else if (asn && entry.asOrg) {
      const re = new RegExp(entry.asOrg, "i");
      const matched = entry.ips.filter((ip) => re.test(asn(ip) ?? ""));
      if (matched.length) {
        ips = matched;
        source = "fallback list verified against dbip-asn-lite.mmdb";
      } else source = "fallback list (not matched in dbip-asn-lite.mmdb)";
    }
    out.set(id, { id, entry, ips, source });
  }
  return out;
}
