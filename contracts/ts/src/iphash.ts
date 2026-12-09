import { createHmac } from "node:crypto";
import { isIPv4, isIPv6 } from "node:net";

function parseV4(s: string): number[] | null {
  if (!isIPv4(s)) return null;
  return s.split(".").map(Number);
}

/** Parse an IPv6 text address into 8 16-bit groups. */
function parseV6(input: string): number[] | null {
  let s = input;
  const zone = s.indexOf("%");
  if (zone >= 0) s = s.slice(0, zone);
  if (!isIPv6(s)) return null;
  let tailV4: number[] = [];
  const lastColon = s.lastIndexOf(":");
  const last = s.slice(lastColon + 1);
  if (last.includes(".")) {
    const v4 = parseV4(last);
    if (!v4) return null;
    tailV4 = [((v4[0] ?? 0) << 8) | (v4[1] ?? 0), ((v4[2] ?? 0) << 8) | (v4[3] ?? 0)];
    s = s.slice(0, lastColon + 1) + "0:0";
  }
  const parts = s.split("::");
  const head = parts[0] ? parts[0].split(":") : [];
  const tail = parts.length > 1 && parts[1] ? parts[1].split(":") : [];
  const fill = parts.length > 1 ? 8 - head.length - tail.length : 0;
  const groups = [...head, ...Array<string>(fill).fill("0"), ...tail].map((g) => parseInt(g, 16));
  if (groups.length !== 8 || groups.some((g) => Number.isNaN(g))) return null;
  if (tailV4.length) {
    groups[6] = tailV4[0] ?? 0;
    groups[7] = tailV4[1] ?? 0;
  }
  return groups;
}

const hex = (xs: number[]): string => xs.map((x) => x.toString(16)).join(":");

/** RFC 5952 formatting of 8 groups (longest zero run >= 2 compressed, first wins ties). */
function formatV6(g: number[]): string {
  let bestStart = -1;
  let bestLen = 0;
  for (let i = 0; i < 8;) {
    if (g[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && g[j] === 0) j++;
    if (j - i > bestLen) {
      bestStart = i;
      bestLen = j - i;
    }
    i = j;
  }
  if (bestLen < 2) return hex(g);
  return `${hex(g.slice(0, bestStart))}::${hex(g.slice(bestStart + bestLen))}`;
}

/**
 * Canonical IP string, identical to Go `netip.Addr.Unmap().String()`:
 * IPv4 dotted quad (IPv4-mapped IPv6 unmapped), IPv6 RFC 5952 lowercase.
 */
export function canonicalIp(ip: string): string {
  const v4 = parseV4(ip);
  if (v4) return v4.join(".");
  const g = parseV6(ip);
  if (!g) throw new Error(`invalid IP address: ${ip}`);
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) {
    const a = g[6] ?? 0;
    const b = g[7] ?? 0;
    return [a >> 8, a & 255, b >> 8, b & 255].join(".");
  }
  return formatV6(g);
}

/** ipHash = lowercase hex(HMAC-SHA256(key, canonical IP))[:32] (architecture §11). */
export function hashIp(key: string | Uint8Array, ip: string): string {
  return createHmac("sha256", key).update(canonicalIp(ip), "utf8").digest("hex").slice(0, 32);
}
