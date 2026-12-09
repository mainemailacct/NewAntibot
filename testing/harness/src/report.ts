import { m2Label } from "./m2-baseline.js";
import type { Bucket, CaseRecord, Expected, HumanClass, Outcome } from "./types.js";

export const BUCKETS: Bucket[] = [
  "ALLOW",
  "WHITELIST",
  "CHALLENGE_PASSED",
  "CHALLENGE_STUCK",
  "SENSOR_PASSED",
  "SENSOR_STUCK",
  "DECEIVE",
  "BLOCK",
  "ERROR",
];

export const OUTCOMES: Outcome[] = ["destination", "targeted", "decoy", "decoy_generated", "tarpit", "block", "stuck_sensor", "stuck_pow", "stuck_puzzle", "stuck_challenge", "error"];

/** Unresolved = the client stopped at a page that never reached a verdict: sensor, PoW or puzzle page (challenge pages count since M3). */
export const isUnresolved = (o: Outcome): boolean => o === "stuck_sensor" || o === "stuck_pow" || o === "stuck_puzzle";

export interface CellStats {
  n: number;
  counts: Record<Bucket, number>;
}

export function emptyCounts(): Record<Bucket, number> {
  return {
    ALLOW: 0,
    WHITELIST: 0,
    CHALLENGE_PASSED: 0,
    CHALLENGE_STUCK: 0,
    SENSOR_PASSED: 0,
    SENSOR_STUCK: 0,
    DECEIVE: 0,
    BLOCK: 0,
    ERROR: 0,
  };
}

export function cellStats(records: CaseRecord[]): CellStats {
  const counts = emptyCounts();
  for (const r of records) counts[r.attribution.bucket]++;
  return { n: records.length, counts };
}

/** Records that carry a usable outcome (client/edge errors are excluded from rates). */
export function valid(records: CaseRecord[]): CaseRecord[] {
  return records.filter((r) => r.attribution.bucket !== "ERROR");
}

/** Final outcome of a record (derived from the bucket for records without one). */
export function outcomeOf(r: CaseRecord): Outcome {
  return r.attribution.outcome;
}

const REACHED: Outcome[] = ["destination", "targeted"];

/**
 * A bot is "detected" when it did not reach the destination: decoy, tarpit/403, or it never
 * completed the sensor / challenge. (Stuck at the sensor = "unresolved" in dashboard terms.)
 */
export function isDetected(r: CaseRecord): boolean {
  // beacon forgery reaches the destination by design: it is detected when the post-hoc beacon verdict says bot
  if (r.detectVia === "beacon") return r.attribution.beacon?.verdict === "bot";
  // credential abuse is detected when any attempt was flagged / limited
  if (r.detectVia === "login") return (r.attribution.login?.flagged ?? 0) > 0;
  return !REACHED.includes(outcomeOf(r)) && r.attribution.bucket !== "WHITELIST";
}

/**
 * Human false positive (M2): anything except destination/targeted, i.e. decoy, tarpit, 403, stuck at the
 * sensor or at a challenge, or an interactive challenge shown. Client/edge errors are excluded via valid().
 */
export function isFalsePositive(r: CaseRecord): boolean {
  return !REACHED.includes(outcomeOf(r)) || r.attribution.interactiveChallenge;
}

/** Human-standing report class of a record. */
export function humanClassOf(r: CaseRecord): HumanClass {
  return r.humanClass ?? (r.humanScripted ? "automation" : r.group === "ip" ? "probe" : "normal");
}

/** Real, non-automated browsers (feed the headline human FP rate). */
export function isRealHuman(r: CaseRecord): boolean {
  return r.expected === "human" && ["normal", "privacy", "nojs"].includes(humanClassOf(r));
}

export interface Rate {
  num: number;
  den: number;
  /** Percentage 0..100, null when den is 0. */
  pct: number | null;
}

export function rate(num: number, den: number): Rate {
  return { num, den, pct: den === 0 ? null : (num / den) * 100 };
}

export function fmtRate(r: Rate): string {
  return r.pct === null ? "n/a" : `${r.pct.toFixed(1)}% (${r.num}/${r.den})`;
}

export function detectionRate(records: CaseRecord[]): Rate {
  const bots = valid(records.filter((r) => r.expected === "bot"));
  return rate(bots.filter(isDetected).length, bots.length);
}

export function falsePositiveRate(records: CaseRecord[]): Rate {
  const humans = valid(records.filter((r) => r.expected === "human"));
  return rate(humans.filter(isFalsePositive).length, humans.length);
}

/** Share of CHALLENGE decisions that ended at the destination. */
export function challengePassRate(records: CaseRecord[]): Rate {
  const ch = records.filter(
    (r) => r.attribution.bucket === "CHALLENGE_PASSED" || r.attribution.bucket === "CHALLENGE_STUCK",
  );
  return rate(ch.filter((r) => r.attribution.bucket === "CHALLENGE_PASSED").length, ch.length);
}

/** PoW / puzzle pass rate: of the runs that were served a PoW or puzzle page, the share that ended at the destination. */
export function powPassRate(records: CaseRecord[]): Rate {
  const served = valid(records).filter((r) => r.attribution.powPage || r.attribution.puzzlePage);
  return rate(served.filter((r) => REACHED.includes(outcomeOf(r))).length, served.length);
}

export interface SolveStats {
  n: number;
  p50?: number;
  p95?: number;
  max?: number;
  min?: number;
}

/** Distribution of PoW solve times (server-side pow_ms of the challenge decision, else the client's own measure), ms. */
export function powSolveStats(records: CaseRecord[]): SolveStats {
  const v = records.map((r) => r.attribution.powSolveMs).filter((x): x is number => typeof x === "number" && x >= 0);
  return { n: v.length, p50: percentile(v, 50), p95: percentile(v, 95), max: v.length ? Math.max(...v) : undefined, min: v.length ? Math.min(...v) : undefined };
}

/** Verified agents that reached the real destination. */
export function verifiedPassRate(records: CaseRecord[]): Rate {
  const v = valid(records.filter((r) => r.expected === "verified"));
  return rate(v.filter((r) => REACHED.includes(outcomeOf(r))).length, v.length);
}

export function groupBy<T>(items: T[], key: (t: T) => string): Map<string, T[]> {
  const m = new Map<string, T[]>();
  for (const it of items) {
    const k = key(it);
    const arr = m.get(k);
    if (arr) arr.push(it);
    else m.set(k, [it]);
  }
  return m;
}

export interface SignalAgg {
  id: string;
  count: number;
  points: number;
}

/** Top signals by number of cases they fired in (ties: total points, then id). */
export function topSignals(records: CaseRecord[], limit = 5): SignalAgg[] {
  const agg = new Map<string, SignalAgg>();
  for (const r of records) {
    const seen = new Set<string>();
    for (const s of r.attribution.signals) {
      if (s.points === 0 || seen.has(s.id)) continue;
      seen.add(s.id);
      const cur = agg.get(s.id) ?? { id: s.id, count: 0, points: 0 };
      cur.count++;
      cur.points += s.points;
      agg.set(s.id, cur);
    }
  }
  return [...agg.values()]
    .sort((a, b) => b.count - a.count || Math.abs(b.points) - Math.abs(a.points) || (a.id < b.id ? -1 : 1))
    .slice(0, limit);
}

export interface WhitelistResult {
  ran: boolean;
  ip?: string;
  propagationMs?: number;
  timedOut?: boolean;
  thresholdMs: number;
  note?: string;
}

export interface EnvNotes {
  edge: string;
  mockEdge: boolean;
  redis: string;
  node: string;
  platform: string;
  startedAt: string;
  runId: string;
  n: number;
  skipped: { profile: string; reason: string }[];
  notes: string[];
}

export interface MatrixReport {
  env: EnvNotes;
  records: CaseRecord[];
  whitelist: WhitelistResult;
  profileOrder: string[];
  scenarioOrder: string[];
  profileLabels: Record<string, string>;
  /** Per-profile metadata (expected detecting layer, notes). */
  profileMeta?: Record<string, { expectedLayer?: string; browser?: boolean; headed?: boolean }>;
}

/** Percentile (nearest-rank) of a numeric list; undefined for an empty list. */
export function percentile(values: number[], p: number): number | undefined {
  if (values.length === 0) return undefined;
  const v = [...values].sort((a, b) => a - b);
  const idx = Math.min(v.length - 1, Math.max(0, Math.ceil((p / 100) * v.length) - 1));
  return v[idx];
}

export interface RoundTrip {
  n: number;
  p50?: number;
  p95?: number;
  max?: number;
}

/** Sensor page response -> destination reached, over browser runs that completed the sensor. */
export function sensorRoundTrip(records: CaseRecord[]): RoundTrip {
  const v = records.filter((r) => r.browser && r.attribution.sensorPage && r.attribution.roundTripMs !== undefined).map((r) => r.attribution.roundTripMs as number);
  return { n: v.length, p50: percentile(v, 50), p95: percentile(v, 95), max: v.length ? Math.max(...v) : undefined };
}

/** Bot runs that did not reach the destination, with the deciding layer; used for the "caught by layer" table. */
export interface LayerRow {
  profile: string;
  expectedLayer: string;
  n: number;
  detected: number;
  /** Counts of detections by "phase:layer" (e.g. "sensor:L3", "request:L1", "unresolved"). */
  caughtBy: Record<string, number>;
  top: string[];
  /** "Caught in M2?" (m2-baseline.ts). */
  m2: string;
}

export function caughtByLayer(records: CaseRecord[], meta: Record<string, { expectedLayer?: string }> = {}): LayerRow[] {
  const rows: LayerRow[] = [];
  for (const [profile, rs] of groupBy(records.filter((r) => r.expected === "bot" && r.attribution.bucket !== "ERROR"), (r) => r.profileId)) {
    const caughtBy: Record<string, number> = {};
    const sig = new Map<string, number>();
    let detected = 0;
    for (const r of rs) {
      if (!isDetected(r)) continue;
      detected++;
      const l = r.attribution.layer;
      let key: string;
      if (r.detectVia === "login") key = `login risk:${r.attribution.login?.flags.join("+") || "limited"}`;
      else if (r.detectVia === "beacon") key = `beacon:${r.attribution.beacon?.signals.find((x) => x.points > 0)?.id.slice(0, 2).toUpperCase() ?? "L6"}`;
      else if (r.attribution.outcome === "stuck_sensor") key = "unresolved (sensor not run)";
      else if (r.attribution.outcome === "stuck_pow") key = "unresolved (PoW page, never solved)";
      else if (r.attribution.outcome === "stuck_puzzle") key = "unresolved (puzzle page, never solved)";
      else if (!l) key = "unknown (no dev decisions)";
      else key = `${l.phase === "challenge" ? "challenge" : l.phase === "sensor" ? "sensor" : "phase 1"}:${l.decisive ?? "-"}`;
      caughtBy[key] = (caughtBy[key] ?? 0) + 1;
      for (const t of l?.top ?? []) sig.set(t, (sig.get(t) ?? 0) + 1);
    }
    const top = [...sig.entries()].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).slice(0, 3).map(([id, c]) => `${id} (${c})`);
    rows.push({ profile, expectedLayer: meta[profile]?.expectedLayer ?? "-", n: rs.length, detected, caughtBy, top, m2: m2Label(profile) });
  }
  return rows;
}

const EXP_LABEL: Record<Expected, string> = { bot: "bot", human: "human", verified: "verified agent" };

function row(cells: (string | number)[]): string {
  return `| ${cells.join(" | ")} |`;
}

function countOutcomes(rs: CaseRecord[]): Record<Outcome, number> {
  const c = Object.fromEntries(OUTCOMES.map((o) => [o, 0])) as Record<Outcome, number>;
  for (const r of rs) c[outcomeOf(r)]++;
  return c;
}

const ms = (v: number | undefined): string => (v === undefined ? "n/a" : `${Math.round(v)} ms`);

/** M3 report sections (layer table L1-L8/ML, beacon verdicts, conversions by verdict, credential abuse, Web Bot Auth, headed skipped). Empty when no M3 data. */
export function m3Sections(rep: MatrixReport): string[] {
  const out: string[] = [];
  const { records } = rep;

  // per-layer table: how often each layer was the decisive one in a deciding phase (bots detected through the redirect)
  const det = records.filter((r) => r.expected !== "human" && isDetected(r) && r.attribution.layer);
  const layers = ["L1", "L2", "L3", "L4", "L5", "L6", "L7", "L8", "ML"];
  const seenL = new Set(records.flatMap((r) => r.attribution.signals.map((s) => /^ml\./.test(s.id) ? "ML" : /^l(\d)\./.exec(s.id)?.[0]?.toUpperCase().replace(".", "") ?? "")));
  if (det.length > 0 && (seenL.has("L6") || seenL.has("L7") || seenL.has("L8") || seenL.has("ML") || det.some((r) => r.attribution.layer?.phase === "challenge"))) {
    out.push(`## Layers L1-L8 and ML (detected non-humans)`, "");
    out.push(`Decisive = the layer with the most positive points in the deciding phase's score; "fired" = the layer has a positive signal in the final score.`, "");
    out.push(row(["layer", "decisive: request", "decisive: sensor", "decisive: challenge", "fired in final score (cases)"]), row(Array(5).fill("---")));
    for (const l of layers) {
      const cnt = (ph: string): number => det.filter((r) => r.attribution.layer?.phase === ph && r.attribution.layer.decisive === l).length;
      const fired = records.filter((r) => r.attribution.signals.some((s) => s.points > 0 && (l === "ML" ? /^ml\./.test(s.id) : new RegExp(`^${l.toLowerCase()}\\.`).test(s.id)))).length;
      out.push(row([l, cnt("request"), cnt("sensor"), cnt("challenge"), fired]));
    }
    out.push("");
  }

  const withBeacon = records.filter((r) => r.attribution.beacon);
  if (withBeacon.length) {
    out.push(`## Landing beacon verdicts (post-hoc, never changes the redirect)`, "");
    out.push(`Verdict heuristic: >= 3 positive L6 points or risk >= 70 = bot; \`l6.input.natural\` = human; else unknown. Harness humans produce little or no input, so "unknown" is the expected human result.`, "");
    out.push(row(["profile", "expected", "n beacons", "bot", "human", "unknown", "top L6 signals"]), row(Array(7).fill("---")));
    for (const [p, rs] of groupBy(withBeacon, (r) => r.profileId)) {
      const v = (x: string): number => rs.filter((r) => r.attribution.beacon?.verdict === x).length;
      out.push(row([`\`${p}\``, rs[0] ? EXP_LABEL[rs[0].expected] : "", rs.length, v("bot"), v("human"), v("unknown"), topSignals(rs.map((r) => ({ ...r, attribution: { ...r.attribution, signals: r.attribution.beacon?.signals ?? [] } })), 3).map((s) => `${s.id} (${s.count})`).join(", ") || "-"]));
    }
    out.push("");
  }

  const conv = records.filter((r) => r.conversion);
  if (conv.length) {
    out.push(`## Conversions by verdict (simulated pixel and postback)`, "");
    out.push(`Humans always convert, bots that reached the destination convert every other run (bot conversions are the fraud signal). Final verdict: reached the destination = allowed; the harness never converts decoyed runs (no click id on decoys).`, "");
    out.push(row(["ground truth", "final verdict", "pixel", "postback", "accepted (2xx)", "value"]), row(Array(6).fill("---")));
    for (const [k, rs] of groupBy(conv, (r) => `${r.expected === "human" ? "human" : r.expected === "verified" ? "verified agent" : "bot"}|${REACHED.includes(r.attribution.outcome) ? "allowed" : "denied"}`)) {
      const [gt, fv] = k.split("|");
      out.push(row([gt ?? "", fv ?? "", rs.filter((r) => r.conversion?.source === "pixel").length, rs.filter((r) => r.conversion?.source === "postback").length, rs.filter((r) => (r.conversion?.status ?? 0) >= 200 && (r.conversion?.status ?? 0) < 300).length, rs.reduce((a, r) => a + (r.conversion?.value ?? 0), 0).toFixed(2)]));
    }
    out.push("");
  }

  const cred = records.filter((r) => r.attribution.login);
  if (cred.length) {
    out.push(`## Credential abuse (risk API / platform login)`, "");
    out.push(row(["profile", "target", "runs", "attempts", "flagged", "first flag at attempt", "final answer", "flags"]), row(Array(8).fill("---")));
    for (const [p, rs] of groupBy(cred, (r) => r.profileId)) {
      const l = rs.map((r) => r.attribution.login).filter((x): x is NonNullable<typeof x> => !!x);
      const firsts = l.map((x) => x.firstFlagAt).filter((x): x is number => x !== undefined);
      out.push(row([`\`${p}\``, l[0]?.target ?? "", rs.length, l.reduce((a, x) => a + x.attempts, 0), l.reduce((a, x) => a + x.flagged, 0), firsts.length ? `${Math.min(...firsts)}-${Math.max(...firsts)}` : "never", [...new Set(l.map((x) => x.final))].join("/"), [...new Set(l.flatMap((x) => x.flags))].join(", ") || "-"]));
    }
    out.push("");
  }

  const wba = records.filter((r) => r.profileId.startsWith("webbotauth-"));
  if (wba.length) {
    out.push(`## Web Bot Auth`, "");
    out.push(`Edge env: \`AB_BOTAUTH_TRUSTED\` containing the harness trusted agent host = scenario \`...-botauth-on\` (trusted agent expected: verified, reaches the real destination, no sensor page); not containing it = \`...-off\` (the same agent is only "declared").`, "");
    out.push(row(["profile", "scenario", "n", "reached destination", "decoyed", "signals"]), row(Array(6).fill("---")));
    for (const [k, rs] of groupBy(wba, (r) => `${r.profileId}|${r.scenarioId}`)) {
      const [p, sc] = k.split("|");
      out.push(row([`\`${p}\``, sc ?? "", rs.length, rs.filter((r) => REACHED.includes(r.attribution.outcome)).length, rs.filter((r) => r.attribution.outcome === "decoy" || r.attribution.outcome === "decoy_generated").length, topSignals(rs, 3).map((s) => `${s.id} (${s.count})`).join(", ") || "-"]));
    }
    out.push("");
  }

  const headedSkipped = rep.env.skipped.filter((s) => s.reason === "skipped (headed)");
  if (headedSkipped.length) {
    out.push(`## Skipped (headed)`, "");
    out.push(`Window-free run: ${headedSkipped.length} profile(s) open visible windows and were not run. They belong to the headed batch (\`--allow-headed\`, README).`, "");
    for (const s of headedSkipped) out.push(`- \`${s.profile}\`: skipped (headed)`);
    out.push("");
  }
  const traps = records.filter((r) => r.attribution.trap);
  if (traps.length) {
    out.push(`## Traps (honeypot / canary / generated decoy)`, "");
    out.push(row(["profile", "trap signal", "cases"]), row(Array(3).fill("---")));
    for (const [k, rs] of groupBy(traps, (r) => `${r.profileId}|${r.attribution.trap}`)) {
      const [p, t] = k.split("|");
      out.push(row([`\`${p}\``, t ?? "", rs.length]));
    }
    out.push("");
  }
  return out;
}

/** Render matrix.md. Pure and deterministic for a given input. */
export function renderMarkdown(rep: MatrixReport): string {
  const out: string[] = [];
  const { records } = rep;
  const meta = rep.profileMeta ?? {};
  out.push(`# Bot-vs-human test matrix`, "");
  out.push(`Run \`${rep.env.runId}\` started ${rep.env.startedAt}; edge \`${rep.env.edge}\`${rep.env.mockEdge ? " (MOCK EDGE)" : ""}; n=${rep.env.n} per profile x scenario.`, "");

  out.push(`## Summary`, "");
  out.push(`- Bot detection rate (bot did not reach destination/targeted): **${fmtRate(detectionRate(records))}**`);
  const humans = records.filter((r) => r.expected === "human" && r.group === "human");
  const real = humans.filter(isRealHuman);
  out.push(`- Human false-positive rate, real non-automated browsers (anything except destination/targeted): **${fmtRate(falsePositiveRate(real))}**`);
  for (const [label, cls] of [["normally launched", "normal"], ["privacy (InPrivate/Incognito, tracking prevention, RFP, Brave)", "privacy"], ["JavaScript disabled", "nojs"]] as const) {
    const rs = real.filter((r) => humanClassOf(r) === cls);
    if (rs.length) out.push(`  - ${label}: ${fmtRate(falsePositiveRate(rs))}`);
  }
  const auto = records.filter((r) => r.expected === "human" && humanClassOf(r) === "automation");
  if (auto.length) out.push(`- Automation-labelled scripted humans (Playwright flags; expected to be DETECTED in M2): detected ${fmtRate(rate(valid(auto).filter(isDetected).length, valid(auto).length))}`);
  const probes = records.filter((r) => r.expected === "human" && humanClassOf(r) === "probe");
  if (probes.length) out.push(`- Probes (header-only residential/mobile IP clients, not humans, never run JS): reached destination ${fmtRate(rate(valid(probes).filter((r) => !isDetected(r)).length, valid(probes).length))}; stuck at sensor ${fmtRate(rate(probes.filter((r) => outcomeOf(r) === "stuck_sensor").length, probes.length))}`);
  out.push(`- Invisible-challenge pass rate (CHALLENGE ended at destination): all ${fmtRate(challengePassRate(records))}; humans ${fmtRate(challengePassRate(humans))}`);
  out.push(`- Verified agents reaching the real destination: ${fmtRate(verifiedPassRate(records))}`);
  const unresolved = records.filter((r) => isUnresolved(outcomeOf(r))).length;
  const errors = records.filter((r) => outcomeOf(r) === "error").length;
  const byKind = (o: Outcome): number => records.filter((r) => outcomeOf(r) === o).length;
  out.push(`- Unresolved (stuck at the sensor page, a PoW page or a puzzle page, never completed): **${unresolved}** (sensor ${byKind("stuck_sensor")}, PoW ${byKind("stuck_pow")}, puzzle ${byKind("stuck_puzzle")}); client/edge errors (excluded from rates): ${errors}`);
  const served = records.filter((r) => r.attribution.powPage || r.attribution.puzzlePage);
  if (served.length) {
    const hs = served.filter((r) => r.expected === "human");
    const bs = served.filter((r) => r.expected !== "human");
    out.push(`- PoW / puzzle challenge pass rate (served a challenge page, ended at the destination): all ${fmtRate(powPassRate(records))}; humans ${fmtRate(powPassRate(hs))}; bots ${fmtRate(powPassRate(bs))}`);
    const humansAll = valid(records.filter((r) => r.expected === "human" && r.group === "human"));
    out.push(`- Human escalation rate (humans served a PoW or puzzle page): ${fmtRate(rate(hs.length, humansAll.length))} - friction, never a block (16.1); puzzle shown to humans: ${fmtRate(rate(hs.filter((r) => r.attribution.puzzlePage).length, humansAll.length))}`);
    const ss = powSolveStats(served);
    out.push(`- PoW solve time (server pow_ms, else client-measured): n=${ss.n}, p50 ${ms(ss.p50)}, p95 ${ms(ss.p95)}, min ${ms(ss.min)}, max ${ms(ss.max)}${ss.p95 !== undefined && ss.p95 > 1500 ? " - above the 1.5 s p95 guardrail" : ""}`);
  }
  const humanRuns = records.filter((r) => r.expected === "human" && r.group === "human" && isRealHuman(r));
  const manyIps = humanRuns.filter((r) => r.attribution.signals.some((s) => s.id === "l4.device.many_ips"));
  if (humanRuns.length) out.push(`- Harness artefact (fix-list 20): \`l4.device.many_ips\` fired on ${manyIps.length} of ${humanRuns.length} human runs - one physical machine simulates several IPs; ${manyIps.length ? "these runs are tagged here, not counted as a detection weakness" : "none observed"}.`);
  const rt = sensorRoundTrip(records);
  out.push(`- Sensor round trip, browsers (sensor page response -> destination): n=${rt.n}, p50 ${ms(rt.p50)}, p95 ${ms(rt.p95)}${rt.p50 === undefined ? "" : rt.p50 < 500 ? " - PASS (< 500 ms p50)" : " - FAIL (target < 500 ms p50)"}${rt.p50 === undefined ? "" : "; every run uses a cold temp profile (GPU/process warm-up included), so this is an upper bound"}`);
  const wl = rep.whitelist;
  if (wl.ran) {
    out.push(
      `- Whitelist propagation: ${wl.propagationMs === undefined ? "NOT OBSERVED" : `${(wl.propagationMs / 1000).toFixed(1)} s`} (limit ${wl.thresholdMs / 1000} s)${wl.timedOut ? " - FAILED" : wl.propagationMs !== undefined ? " - PASS" : ""}${wl.note ? ` - ${wl.note}` : ""}`,
    );
  } else out.push(`- Whitelist propagation: not run${wl.note ? ` (${wl.note})` : ""}`);
  out.push("");

  out.push(`## Human false positives by class and IP class`, "");
  out.push(row(["class", "ip class", "n", "FP", "stuck at sensor"]), row(Array(5).fill("---")));
  const hGroups = groupBy(real, (r) => `${humanClassOf(r)}|${r.ipClass ?? "-"}`);
  for (const k of [...hGroups.keys()].sort()) {
    const rs = hGroups.get(k) ?? [];
    const [cls, ipc] = k.split("|");
    out.push(row([cls ?? "", ipc ?? "", valid(rs).length, fmtRate(falsePositiveRate(rs)), rs.filter((r) => outcomeOf(r) === "stuck_sensor").length]));
  }
  out.push("");

  out.push(`## Detection rate per bot category`, "");
  out.push(row(["category", "n", "detected", "rate"]), row(["---", "---", "---", "---"]));
  const bots = records.filter((r) => r.expected === "bot");
  const byCat = groupBy(bots, (r) => r.category);
  for (const cat of [...byCat.keys()].sort()) {
    const rs = byCat.get(cat) ?? [];
    const d = detectionRate(rs);
    out.push(row([cat, d.den, d.num, fmtRate(d)]));
  }
  out.push("");

  out.push(`## Caught by layer (bots, dev decisions)`, "");
  out.push(`"phase 1:Lx" = decided at the request phase (decisive layer = most positive points); "sensor:Lx" = decided after the sensor phase; "unresolved" = never completed the sensor (no JS / non-browser).`, "");
  out.push(`Phases: "phase 1" (request), "sensor", "challenge" (PoW / puzzle verification, L6/L7); layers L1-L8 and ML (\`ml.model\`). "Caught in M2?" is the M2 edge's result for the same class (m2-report section 4; \`n/a\` = M3-only feature).`, "");
  out.push(row(["profile", "expected layer", "n", "detected", "caught by", "top signals", "caught in M2?"]), row(Array(7).fill("---")));
  for (const l of caughtByLayer(records, meta).sort((a, b) => rep.profileOrder.indexOf(a.profile) - rep.profileOrder.indexOf(b.profile))) {
    const cb = Object.entries(l.caughtBy).sort((a, b) => b[1] - a[1]).map(([k, c]) => `${k} x${c}`).join(", ") || "-";
    out.push(row([`\`${l.profile}\``, l.expectedLayer, l.n, l.detected, cb, l.top.join(", ") || "-", l.m2]));
  }
  out.push("");

  out.push(`## Matrix (profile x scenario)`, "");
  out.push(
    `Columns are final outcomes: destination, targeted, decoy, gen_decoy (the edge's generated decoy page), tarpit, block (403), stuck at the sensor / PoW / puzzle page, stuck at the M1 challenge, error (client/edge error, excluded from rates). Scenarios: \`{mode}-invisible\` = sensor auto, \`{mode}-sensor-off\` = M1 token flow, \`{mode}-none\` = no challenge (sensor off); \`m3-...\` = M3 scenarios (README).`,
    "",
  );
  out.push(
    row(["profile", "expected", "scenario", "n", "dest", "targeted", "decoy", "gen_decoy", "tarpit", "block", "stuck_sensor", "stuck_pow", "stuck_puzzle", "stuck_chal", "error"]),
    row(Array(15).fill("---")),
  );
  for (const p of rep.profileOrder) {
    for (const sc of rep.scenarioOrder) {
      const rs = records.filter((r) => r.profileId === p && r.scenarioId === sc);
      if (rs.length === 0) continue;
      const c = countOutcomes(rs);
      const first = rs[0];
      const exp = first ? EXP_LABEL[first.expected] + (first.expected === "human" && humanClassOf(first) !== "normal" ? ` (${humanClassOf(first)})` : "") : "";
      out.push(row([`\`${p}\``, exp, sc, rs.length, c.destination, c.targeted, c.decoy, c.decoy_generated, c.tarpit, c.block, c.stuck_sensor, c.stuck_pow, c.stuck_puzzle, c.stuck_challenge, c.error]));
    }
  }
  out.push("");

  out.push(`## Per-profile rates and top signals`, "");
  out.push(row(["profile", "label", "expected", "result", "top 5 signals (cases fired)"]), row(Array(5).fill("---")));
  for (const p of rep.profileOrder) {
    const rs = records.filter((r) => r.profileId === p);
    const first = rs[0];
    if (!first) continue;
    let result = "";
    if (first.expected === "bot") result = `detected ${fmtRate(detectionRate(rs))}`;
    else if (first.expected === "human") result = `FP ${fmtRate(falsePositiveRate(rs))}; invisible-challenge pass ${fmtRate(challengePassRate(rs))}`;
    else result = `reached destination ${fmtRate(verifiedPassRate(rs))}`;
    const sigs = topSignals(rs).map((s) => `${s.id} (${s.count})`).join(", ") || "-";
    out.push(row([`\`${p}\``, rep.profileLabels[p] ?? p, EXP_LABEL[first.expected], result, sigs]));
  }
  out.push("");

  out.push(...m3Sections(rep));

  out.push(`## Environment notes`, "");
  out.push(`- node ${rep.env.node} on ${rep.env.platform}; redis ${rep.env.redis}`);
  if (rep.env.skipped.length) {
    out.push(`- Skipped profiles:`);
    for (const s of rep.env.skipped) out.push(`  - \`${s.profile}\`: ${s.reason}`);
  }
  for (const n of rep.env.notes) out.push(`- ${n}`);
  out.push("");
  return out.join("\n");
}
