import { canonicalIp } from "@antibot/contracts";
import { isIP } from "node:net";
import { ipToBigInt } from "./ip.js";

export class CidrError extends Error {}

const MIN_PREFIX_V4 = 8;
const MIN_PREFIX_V6 = 16;

/**
 * Normalize an IP or CIDR to canonical network form (`1.2.3.4/32`, `2001:db8::/48`).
 * Host bits are masked. Throws CidrError for invalid input or overly broad prefixes.
 */
export function normalizeCidr(input: string): string {
  const raw = input.trim();
  const [addr, pfx, ...rest] = raw.split("/");
  if (!addr || rest.length > 0 || !isIP(addr)) throw new CidrError("Invalid IP address or CIDR");
  let ip = canonicalIp(addr);
  let bits: 32 | 128 = isIP(ip) === 4 ? 32 : 128;
  let prefix: number = bits;
  if (pfx !== undefined) {
    if (!/^\d{1,3}$/.test(pfx)) throw new CidrError("Invalid prefix length");
    prefix = Number(pfx);
  }
  if (isIP(addr) === 6 && isIP(ip) === 4) {
    // IPv4-mapped IPv6 was unmapped by canonicalIp; adjust the prefix accordingly.
    if (pfx !== undefined) {
      if (prefix < 96) throw new CidrError("Prefix too broad for an IPv4-mapped address");
      prefix -= 96;
    }
    bits = 32;
  }
  if (prefix > bits) throw new CidrError("Prefix length out of range");
  const min = bits === 32 ? MIN_PREFIX_V4 : MIN_PREFIX_V6;
  if (prefix < min) throw new CidrError(`Prefix too broad (minimum /${min})`);
  const p = ipToBigInt(ip);
  if (!p) throw new CidrError("Invalid IP address");
  const hostBits = BigInt(bits - prefix);
  const net = (p.value >> hostBits) << hostBits;
  ip = formatNet(net, bits);
  return `${ip}/${prefix}`;
}

function formatNet(v: bigint, bits: 32 | 128): string {
  if (bits === 32) return [24n, 16n, 8n, 0n].map((s) => Number((v >> s) & 255n)).join(".");
  const groups: string[] = [];
  for (let i = 7; i >= 0; i--) groups.push(((v >> BigInt(i * 16)) & 0xffffn).toString(16));
  return canonicalIp(groups.join(":"));
}
