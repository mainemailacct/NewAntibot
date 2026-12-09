import type { DecisionLogEntry, DecisionSignal } from "./types";

export const LAYER_NAMES: Record<number, string> = {
  1: "Network",
  2: "HTTP",
  3: "Browser",
  4: "Device",
  5: "Consistency",
  6: "Behavior",
  7: "Challenge",
  8: "Application",
};

const KNOWN: Record<string, string> = {
  "l1.ip.tor_exit": "Tor exit node",
  "l1.ip.known_bad": "IP on a known-bad list",
  "l1.ip.open_proxy": "Open proxy",
  "l1.ip.flagged": "IP flagged recently",
  "l1.asn.datacenter": "Datacenter network",
  "l1.asn.residential": "Residential ISP",
  "l1.asn.mobile": "Mobile carrier",
  "l1.agent.verified": "Verified crawler",
  "l1.agent.claimed_unverified": "Claims to be a crawler, unverified",
  "l1.proxy.fp_diversity": "Many fingerprints from one IP",
  "l1.proxy.ip_churn": "Device hops between IPs",
  "l1.proxy.velocity": "High request velocity",
  "l1.proxy.session_burst": "Burst of sessions",
  "l1.tls.automation_lib": "Automation TLS library",
  "l1.tls.ua_mismatch": "TLS does not match user agent",
  "l1.tls.legacy": "Legacy TLS stack",
  "l1.tls.browser_match": "TLS matches a real browser",
  "l1.tls.plaintext": "Plain HTTP request",
  "l1.tcp.os_mismatch": "TCP stack OS mismatch",
  "l1.tcp.tunnel_mss": "Tunnelled connection (MSS)",
  "l1.tcp.uncommon_stack": "Uncommon TCP stack",
  "l1.tcp.ttl_anomaly": "TTL anomaly",
  "l2.ua.automation_tool": "Automation tool user agent",
  "l2.headers.order_mismatch": "Header order mismatch",
  "l2.secfetch.missing": "Missing Sec-Fetch headers",
  "l2.ch.inconsistent": "Client hints inconsistent",
  "l2.h2.fingerprint_mismatch": "HTTP/2 fingerprint mismatch",
  "l2.headers.accept_anomaly": "Unusual Accept headers",
  "l2.subres.script_missing": "Page script never fetched",
  "l2.cookie.not_persisted": "Cookie not kept by the client",
  "l3.auto.webdriver": "WebDriver automation flag",
  "l3.auto.globals": "Automation framework globals",
  "l3.auto.cdp": "DevTools protocol traces",
  "l3.tamper.native": "Tampered native functions",
  "l3.headless.artifacts": "Headless browser artifacts",
  "l3.iframe.inconsistent": "Inconsistent iframe environment",
  "l3.wasm.anomaly": "WebAssembly anomaly",
  "l3.sensor.no_js": "JavaScript did not run",
  "l3.sensor.no_webcrypto": "No WebCrypto support",
  "l3.sensor.invalid": "Invalid sensor report",
  "l3.sensor.incomplete": "Incomplete sensor report",
  "l4.gpu.software_renderer": "Software GPU renderer",
  "l4.canvas.noise": "Canvas noise injection",
  "l4.hw.implausible": "Implausible hardware",
  "l4.fonts.platform_mismatch": "Fonts do not match the platform",
  "l4.webrtc.ip_mismatch": "WebRTC address differs from IP",
  "l4.device.many_ips": "Device seen on many IPs",
  "l4.device.ip_crowded": "Many devices behind one IP",
  "l4.device.bad_history": "Device with bad history",
  "l4.device.good_history": "Device with good history",
  "l5.tz.geo_mismatch": "Timezone does not match IP country",
  "l5.lang.header_mismatch": "Language differs from header",
  "l5.lang.geo_mismatch": "Language does not match IP country",
  "l5.ua.js_mismatch": "User agent differs from JavaScript",
  "l5.platform.impossible": "Impossible platform combination",
  "l5.tls.sensor_mismatch": "TLS differs from sensor report",
  "l5.ip.changed": "IP changed during the visit",
  "l5.rtt.proxy_chain": "Round-trip time suggests a proxy chain",
  "l7.token.clearance": "Valid clearance token",
  "l6.click.centered": "Clicks land exactly on the centre",
  "l6.drag.robotic": "Robotic drag trajectory",
  "l6.events.untrusted": "Synthetic (untrusted) input events",
  "l6.input.natural": "Natural human input",
  "l6.keys.uniform": "Uniform typing rhythm",
  "l6.motion.static": "Device motion sensors silent",
  "l6.pointer.linear": "Straight-line pointer paths",
  "l6.pointer.synthetic": "Interpolated (synthetic) pointer path",
  "l6.pointer.teleport": "Pointer teleports",
  "l6.pointer.uncoalesced": "Pointer events without coalescing",
  "l6.seq.impossible": "Impossible event sequence",
  "l7.botauth.declared": "Declared bot (signed)",
  "l7.botauth.invalid": "Invalid bot signature",
  "l7.botauth.verified": "Verified signed agent",
  "l7.key.bad_history": "Device key with bad history",
  "l7.key.continuity": "Device key seen before",
  "l7.key.fp_drift": "Device key with changing fingerprint",
  "l7.key.invalid": "Invalid device key proof",
  "l7.pat.valid": "Private Access Token",
  "l7.pow.failed": "Proof of work failed",
  "l7.pow.solved": "Proof of work solved",
  "l7.pow.too_fast": "Proof of work solved implausibly fast",
  "l7.puzzle.failed": "Puzzle failed",
  "l7.puzzle.solved": "Puzzle solved",
  "l8.canary.hit": "Canary link clicked",
  "l8.decoy.followed": "Followed a generated decoy",
  "l8.honeypot.hit": "Honeypot link followed",
  "l8.nav.enumeration": "Enumerating links",
  "l8.nav.funnel_skip": "Skips steps of the funnel",
  "l8.nav.link_burst": "Burst across many links",
  "l8.nav.uniform_timing": "Machine-regular request timing",
};

/** Layer label and one-line description (layers 1-5 are scored by the engine; 7 is the challenge token). */
export const LAYER_INFO: Record<number, { name: string; description: string }> = {
  1: { name: "Network", description: "IP reputation, ASN class, TLS and TCP fingerprints, request velocity." },
  2: { name: "HTTP", description: "Headers, client hints, HTTP/2 behaviour and sub-resource fetches." },
  3: { name: "Browser", description: "Automation flags, tampering and headless artifacts reported by the sensor." },
  4: { name: "Device", description: "GPU, canvas, hardware, fonts and the history of the device hash." },
  5: { name: "Consistency", description: "Cross-checks between network, headers and what the browser reports." },
  6: { name: "Behavior", description: "How the visitor moves, types and scrolls: sensor page, challenge pages and the landing-page beacon. Absence of input is never suspicious." },
  7: { name: "Challenge", description: "Proof of work, puzzle, device key, Private Access Tokens, signed agents and clearance tokens." },
  8: { name: "Application", description: "Navigation patterns, honeypot and canary hits, followed decoys." },
};

export function layerTitle(layer: number): string {
  return `L${layer} ${LAYER_INFO[layer]?.name ?? LAYER_NAMES[layer] ?? "Layer"}`;
}

/** Signals grouped by layer (ascending), each group sorted by absolute points; zero-point signals dropped. */
export function groupByLayer(signals: DecisionSignal[]): { layer: number; signals: DecisionSignal[]; points: number }[] {
  const m = new Map<number, DecisionSignal[]>();
  for (const s of sortedSignals(signals)) m.set(s.layer, [...(m.get(s.layer) ?? []), s]);
  return [...m.entries()].sort((a, b) => a[0] - b[0]).map(([layer, list]) => ({ layer, signals: list, points: list.reduce((a, s) => a + s.points, 0) }));
}

/** Human label for a signal ID (falls back to the last ID segments). */
export function signalLabel(id: string): string {
  const known = KNOWN[id];
  if (known) return known;
  const parts = id.split(".");
  return parts.slice(1).join(" ").replace(/_/g, " ") || id;
}

export function layerOf(s: DecisionSignal): number {
  return s.layer;
}

/** Sum of points per layer, sorted by layer number. */
export function layerTotals(signals: DecisionSignal[]): { layer: number; name: string; points: number }[] {
  const m = new Map<number, number>();
  for (const s of signals) m.set(s.layer, (m.get(s.layer) ?? 0) + s.points);
  return [...m.entries()]
    .sort((a, b) => a[0] - b[0])
    .map(([layer, points]) => ({ layer, name: LAYER_NAMES[layer] ?? `Layer ${layer}`, points }));
}

/** Signals sorted by absolute contribution, zero-point signals dropped. */
export function sortedSignals(signals: DecisionSignal[]): DecisionSignal[] {
  return signals.filter((s) => s.points !== 0).sort((a, b) => Math.abs(b.points) - Math.abs(a.points));
}

/** Label of the strongest risk-increasing signal, or a neutral fallback. */
export function topReason(e: Pick<DecisionLogEntry, "signals" | "action">): string {
  const pos = e.signals.filter((s) => s.points > 0).sort((a, b) => b.points - a.points)[0];
  if (pos) return signalLabel(pos.id);
  const neg = e.signals.filter((s) => s.points < 0).sort((a, b) => a.points - b.points)[0];
  if (neg) return signalLabel(neg.id);
  return e.action === "WHITELIST" ? "Whitelisted address" : "No notable signals";
}
