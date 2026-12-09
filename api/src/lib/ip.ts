import { isIPv4, isIPv6 } from "node:net";

/** Parse an IP into a BigInt and its bit length; IPv4-mapped IPv6 stays IPv6. */
export function ipToBigInt(ip: string): { value: bigint; bits: 32 | 128 } | null {
  if (isIPv4(ip)) {
    const v = ip.split(".").reduce((acc, p) => (acc << 8n) | BigInt(Number(p)), 0n);
    return { value: v, bits: 32 };
  }
  if (!isIPv6(ip)) return null;
  let s = ip.split("%")[0] ?? ip;
  const last = s.slice(s.lastIndexOf(":") + 1);
  if (last.includes(".")) {
    const v4 = ipToBigInt(last);
    if (!v4) return null;
    s = `${s.slice(0, s.lastIndexOf(":") + 1)}${((v4.value >> 16n) & 0xffffn).toString(16)}:${(v4.value & 0xffffn).toString(16)}`;
  }
  const parts = s.split("::");
  const head = parts[0] ? parts[0].split(":") : [];
  const tail = parts.length > 1 && parts[1] ? parts[1].split(":") : [];
  const fill = parts.length > 1 ? 8 - head.length - tail.length : 0;
  const groups = [...head, ...Array<string>(Math.max(fill, 0)).fill("0"), ...tail];
  if (groups.length !== 8) return null;
  let v = 0n;
  for (const g of groups) v = (v << 16n) | BigInt(parseInt(g, 16));
  return { value: v, bits: 128 };
}

/** True for private, loopback, link-local, CGNAT, multicast, reserved and unspecified addresses. */
export function isNonPublicIp(ip: string): boolean {
  const p = ipToBigInt(ip);
  if (!p) return false;
  if (p.bits === 32) return isNonPublicV4(Number(p.value));
  const v = p.value;
  if (v >> 32n === 0xffffn) return isNonPublicV4(Number(v & 0xffffffffn)); // ::ffff:a.b.c.d
  if (v === 0n || v === 1n) return true; // :: and ::1
  if (v >> 121n === 0x7en) return true; // fc00::/7
  if (v >> 118n === 0x3fan) return true; // fe80::/10
  if (v >> 120n === 0xffn) return true; // ff00::/8
  return false;
}

function isNonPublicV4(n: number): boolean {
  const a = n >>> 24;
  const b = (n >>> 16) & 255;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 192 && b === 0 && ((n >>> 8) & 255) === 0) return true; // 192.0.0.0/24
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a >= 224) return true; // multicast + reserved + broadcast
  return false;
}
