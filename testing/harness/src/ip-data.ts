/**
 * Static IP fixtures used for X-AB-Test-Client-IP. Each entry is a documented, publicly
 * known allocation; candidate IPs sit inside the listed CIDR. The mock edge classifies
 * with the same table; the real edge uses its own DB-IP / feed data.
 */
export type IpClass = "datacenter" | "residential" | "mobile" | "tor" | "googlebot";

export interface IpEntry {
  /** Short vendor / ISP label. */
  name: string;
  cidr: string;
  /** Candidate IPs inside `cidr` (deterministic rotation by iteration). */
  ips: string[];
  class: IpClass;
  /** Regexp source matching the expected ASN organisation in dbip-asn-lite. */
  asOrg?: string;
}

export const IP_ENTRIES: Record<string, IpEntry> = {
  aws: { name: "AWS eu-central-1", cidr: "3.120.0.0/14", ips: ["3.120.0.10", "3.121.4.20", "3.122.8.30"], class: "datacenter", asOrg: "amazon" },
  gcp: { name: "Google Cloud", cidr: "34.64.0.0/10", ips: ["34.89.0.10", "34.90.4.20", "34.91.8.30"], class: "datacenter", asOrg: "google" },
  azure: { name: "Microsoft Azure", cidr: "40.112.0.0/13", ips: ["40.112.0.10", "40.113.4.20", "40.114.8.30"], class: "datacenter", asOrg: "microsoft" },
  hetzner: { name: "Hetzner", cidr: "88.198.0.0/16", ips: ["88.198.0.10", "88.198.4.20", "88.198.8.30"], class: "datacenter", asOrg: "hetzner" },
  digitalocean: { name: "DigitalOcean", cidr: "159.89.0.0/16", ips: ["159.89.0.10", "159.89.4.20", "159.89.8.30"], class: "datacenter", asOrg: "digitalocean" },
  comcast: { name: "Comcast (US cable)", cidr: "73.0.0.0/8", ips: ["73.158.0.10", "73.158.4.20"], class: "residential", asOrg: "comcast" },
  swisscom: { name: "Swisscom (CH)", cidr: "85.0.0.0/13", ips: ["85.4.0.10", "85.4.4.20"], class: "residential", asOrg: "swisscom" },
  dtag: { name: "Deutsche Telekom (DE)", cidr: "87.128.0.0/10", ips: ["87.150.0.10", "87.150.4.20"], class: "residential", asOrg: "telekom" },
  orange: { name: "Orange (FR)", cidr: "90.0.0.0/9", ips: ["90.84.0.10", "90.84.4.20"], class: "residential", asOrg: "orange" },
  tmobile: { name: "T-Mobile US (mobile)", cidr: "172.56.0.0/13", ips: ["172.58.0.10", "172.58.4.20"], class: "mobile", asOrg: "t-mobile" },
  verizon: { name: "Verizon Wireless (mobile)", cidr: "174.192.0.0/10", ips: ["174.200.0.10", "174.200.4.20"], class: "mobile", asOrg: "verizon" },
  tor: { name: "Tor exit (fallback list)", cidr: "185.220.101.0/24", ips: ["185.220.101.1", "185.220.101.2", "185.220.101.3"], class: "tor" },
  googlebot: { name: "Googlebot published range", cidr: "66.249.64.0/19", ips: ["66.249.66.1", "66.249.66.2", "66.249.66.3"], class: "googlebot" },
};

/** Parse a dotted-quad into an unsigned 32-bit integer; null when not IPv4. */
export function ipv4ToInt(ip: string): number | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!m) return null;
  const p = m.slice(1).map(Number);
  if (p.some((x) => x > 255)) return null;
  return (((p[0] ?? 0) << 24) | ((p[1] ?? 0) << 16) | ((p[2] ?? 0) << 8) | (p[3] ?? 0)) >>> 0;
}

/** True when `ip` is inside IPv4 `cidr`. IPv6 / malformed input returns false. */
export function cidrContains(cidr: string, ip: string): boolean {
  const [base, bitsRaw] = cidr.split("/");
  const b = ipv4ToInt(base ?? "");
  const x = ipv4ToInt(ip);
  if (b === null || x === null) return false;
  const bits = bitsRaw === undefined ? 32 : Number(bitsRaw);
  if (!Number.isInteger(bits) || bits < 0 || bits > 32) return false;
  if (bits === 0) return true;
  const mask = (0xffffffff << (32 - bits)) >>> 0;
  return ((b & mask) >>> 0) === ((x & mask) >>> 0);
}

/** Classify an IP using the static table (used by the mock edge). */
export function classifyIp(ip: string): IpClass | undefined {
  for (const e of Object.values(IP_ENTRIES)) if (cidrContains(e.cidr, ip)) return e.class;
  return undefined;
}
