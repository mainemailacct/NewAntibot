/**
 * The M2 comparison column ("caught in M2?"): what the M2 edge did with the same client class, from
 * docs/reports/m2-report.md section 4 (real edge, n = 5, strict / balanced). M3-only profiles have no M2 run; their entry says what the M2
 * layers would have done with that class and why ("n/a" = the feature does not exist in M2).
 */
export type M2Caught = "yes" | "partly" | "no" | "n/a";

export interface M2Entry {
  caught: M2Caught;
  /** Short evidence with the M2 report reference. */
  note: string;
}

export const M2_BASELINE: Record<string, M2Entry> = {
  // M3 profiles
  "mouse-linear": { caught: "no", note: "M2 sensor: quiet CDP Chromium shows only l3.auto.cdp (risk 17-35 < Challenge, fail-open); stealth headless passed balanced 0/5 (m2 4.2, 6)" },
  "mouse-bezier": { caught: "no", note: "same as mouse-linear: no L6 in M2, l3.auto.cdp alone never decoys (m2 6)" },
  "mouse-replay": { caught: "no", note: "same as mouse-linear" },
  "input-replay": { caught: "no", note: "same as mouse-linear" },
  "mouse-hybrid-puzzle": { caught: "no", note: "no puzzle and no L6 in M2" },
  "mouse-bezier-headed": { caught: "no", note: "headed stealth/automation with hidden switches passed 0/9 strict/balanced (m2 4.4)" },
  "pow-farm": { caught: "partly", note: "datacenter IP: M2 sends CHALLENGE to the invisible JS token page; a no-JS client stays stuck there (stuck_challenge, m2 4.2 / M1 flow 79.5 %), no PoW exists" },
  "pow-refuser": { caught: "partly", note: "M2: stuck at the M1 token page = detected as stuck, never a decoy" },
  "honeypot-crawler": { caught: "yes", note: "Node TLS/header stack is caught at phase 1 by L1/L2/L5 (spoofed-UA libraries 100 %, m2 4.2): M2 catches it, but not by L8" },
  "enumeration-scraper": { caught: "yes", note: "same: caught by the HTTP stack at phase 1, not by navigation behaviour" },
  "canary-clicker": { caught: "yes", note: "same: caught by the HTTP stack; M2 has no canary" },
  "webbotauth-trusted": { caught: "n/a", note: "no Web Bot Auth in M2: a signed agent is just an HTTP client from a datacenter IP (decoyed)" },
  "webbotauth-untrusted": { caught: "yes", note: "decoyed by L1/L2 in M2 (datacenter, HTTP stack); M3 labels it a declared bot" },
  "webbotauth-invalid": { caught: "yes", note: "decoyed by L1/L2 in M2" },
  "credential-stuffer": { caught: "n/a", note: "M2 has only platform login lockouts; no operator login risk API" },
  "password-sprayer": { caught: "n/a", note: "no spray detection in M2" },
  "credential-stuffer-platform": { caught: "partly", note: "M2 lockouts / rate limits only" },
  "password-sprayer-platform": { caught: "no", note: "no password-spray counters in M2" },
  "beacon-forger": { caught: "n/a", note: "no beacon / click id in M2" },
  "variant-forger": { caught: "yes", note: "sensor-forge / replay 100 % in M2 (phase 1 TLS/headers; ticket path covered by Go tests, m2 4.2)" },
  "key-cloner": { caught: "no", note: "no device key in M2; stealth headless passed balanced (m2 4.2)" },
  "puppeteer-stealth-headed-m3": { caught: "no", note: "M2: 0/5 strict, 0/4 balanced (m2 4.4)" },
  "playwright-stealth-headed-m3": { caught: "no", note: "M2: 0/4 strict, 0/5 balanced (m2 4.4)" },
  "antidetect-noise-m3": { caught: "no", note: "M2: 1/5 strict, 0/5 balanced (m2 4.4)" },
  // M2 profiles repeated in M3 matrices (numbers from m2-report 4.2 / 4.4)
  "puppeteer-stealth-headed": { caught: "no", note: "0/5 strict, 0/4 balanced (m2 4.4)" },
  "playwright-stealth-headed": { caught: "no", note: "0/4 strict, 0/5 balanced (m2 4.4)" },
  "puppeteer-stealth-headless": { caught: "partly", note: "5/5 strict, 0/5 balanced (m2 4.4)" },
  "playwright-stealth-headless": { caught: "partly", note: "5/5 strict, 3/5 balanced (m2 4.4)" },
  "antidetect-noise": { caught: "no", note: "1/5 strict, 0/5 balanced (m2 4.4)" },
  "sensor-forge": { caught: "yes", note: "100 % (m2 4.2)" },
  "sensor-replay": { caught: "yes", note: "100 % (m2 4.2)" },
  "curl-impersonate": { caught: "partly", note: "strict/balanced: stuck at the sensor page (unresolved); permissive: reaches the destination (m2 4.2)" },
};

/** Entry for a profile id (exact, then by M2 prefix for the generic classes). */
export function m2Entry(profileId: string): M2Entry | undefined {
  if (M2_BASELINE[profileId]) return M2_BASELINE[profileId];
  if (profileId.startsWith("ip-datacenter") || profileId === "ip-tor-exit") return { caught: "yes", note: "datacenter / Tor IPs 100 % (m2 4.2)" };
  if (/^(curl|wget|python|go-|node-|axios)/.test(profileId)) return { caught: "yes", note: "http tools / libraries 100 % (m2 4.2)" };
  return undefined;
}

export const m2Label = (profileId: string): string => {
  const e = m2Entry(profileId);
  return e ? `${e.caught === "n/a" ? "n/a (M3 feature)" : e.caught}: ${e.note}` : "-";
};
