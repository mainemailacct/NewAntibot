import type {
  Attribution,
  BeaconVerdict,
  Bucket,
  ClientResult,
  DevDecision,
  Endpoint,
  LayerAttribution,
  Outcome,
  OutcomeHit,
} from "./types.js";

const CHALLENGE_MARKERS = ["data-ab-challenge", "ab-challenge"];
const POW_PAGE = /\/__ab\/c\/(p(?![A-Za-z0-9])|[A-Za-z0-9_.-]+\.js)/;
const PUZZLE_PAGE = /\/__ab\/c\/z(?![A-Za-z0-9])/;
const SENSOR_SCRIPT = /<script\b[^>]*\bsrc\s*=\s*["']?[^"'>\s]*\/__ab\/s\//i;

/** Detect the M1 invisible token page from the first bytes of a body. */
export function looksLikeChallenge(bodyHead: string | undefined): boolean {
  if (!bodyHead) return false;
  if (looksLikePowPage(bodyHead) || looksLikePuzzlePage(bodyHead)) return false;
  return CHALLENGE_MARKERS.some((m) => bodyHead.includes(m)) || (bodyHead.includes("/__ab/c/") && !bodyHead.includes("/__ab/s/"));
}

/** M3 PoW page: an HTML page whose script is the challenge script `/__ab/c/{buildId}.js` (16.3) or that links `/__ab/c/p`. */
export function looksLikePowPage(bodyHead: string | undefined): boolean {
  return !!bodyHead && POW_PAGE.test(bodyHead) && !PUZZLE_PAGE.test(bodyHead);
}

/** M3 puzzle page (`/__ab/c/z`). */
export function looksLikePuzzlePage(bodyHead: string | undefined): boolean {
  return !!bodyHead && PUZZLE_PAGE.test(bodyHead);
}

/**
 * Detect the M2 sensor page: HTML with a script whose URL starts with `/__ab/s/` (architecture 15.13,
 * there is no separate marker). A `<noscript>` link to `/__ab/s/nojs` alone does not count.
 */
export function looksLikeSensorPage(bodyHead: string | undefined): boolean {
  return !!bodyHead && SENSOR_SCRIPT.test(bodyHead);
}

function endpointFromLocation(location: string | undefined, run: string, caseId: string): Endpoint | undefined {
  if (!location) return undefined;
  if (location.includes(`/dest/${run}/${caseId}`)) return "dest";
  if (location.includes(`/targeted/${run}/${caseId}`)) return "targeted";
  if (location.includes(`/decoy/${run}/${caseId}`)) return "decoy";
  return undefined;
}

/** "l3.auto.webdriver" -> "L3", "l6.pointer.linear" -> "L6", "ml.model" -> "ML". */
export function layerOf(signalId: string): string | undefined {
  if (/^ml\./i.test(signalId)) return "ML";
  const m = /^l(\d)\./i.exec(signalId);
  return m ? `L${m[1]}` : undefined;
}

export interface AttributionInput {
  result: ClientResult;
  hits: OutcomeHit[];
  decisions: DevDecision[];
  runId: string;
  caseId: string;
  /** The link has no decoy URL (generated decoy scenario): a decoy without an outcome-server hit is the generated page. */
  noDecoy?: boolean;
}

const byTs = (a: DevDecision, b: DevDecision): number => (a.ts < b.ts ? -1 : a.ts > b.ts ? 1 : 0);

/** The decisions of one request (shared requestId), split by phase. */
export interface PhaseSet {
  requestId?: string;
  request?: DevDecision;
  sensor?: DevDecision;
  /** Last challenge-phase entry (PoW / puzzle verification). */
  challenge?: DevDecision;
  all: DevDecision[];
  beacon?: DevDecision;
  honeypot?: DevDecision;
}

/** `req=<uuid>` of an X-AB-Debug value. */
export function requestIdOfDebug(debug: string | undefined): string | undefined {
  return /\breq=([0-9A-Za-z-]+)/.exec(debug ?? "")?.[1];
}

/**
 * Group the dev decisions of a slug by request and pick the request the client's result describes: the one named by the
 * result's X-AB-Debug `req=` (multi-request clients report their final request), else the earliest request-phase entry.
 */
export function splitPhases(decisions: DevDecision[], rid?: string): PhaseSet {
  const sorted = [...decisions].sort(byTs);
  const isRequest = (d: DevDecision): boolean => (d.phase === undefined || d.phase === "request") && (d.eventType === undefined || d.eventType === "decision");
  let requestId = rid && sorted.some((d) => d.requestId === rid) ? rid : undefined;
  requestId ??= sorted.find(isRequest)?.requestId ?? sorted[0]?.requestId;
  const all = sorted.filter((d) => d.requestId === requestId);
  const last = (f: (d: DevDecision) => boolean): DevDecision | undefined => [...all].reverse().find(f);
  return {
    requestId,
    all,
    request: all.find(isRequest),
    sensor: last((d) => d.phase === "sensor"),
    challenge: last((d) => d.phase === "challenge"),
    beacon: last((d) => d.phase === "beacon" || d.eventType === "behavior"),
    honeypot: last((d) => d.eventType === "honeypot"),
  };
}

/** Post-hoc beacon verdict: >= 3 positive points of L6 signals or risk >= 70 = bot, an l6.input.natural = human, else unknown. */
export function beaconVerdict(d: DevDecision | undefined): BeaconVerdict | undefined {
  if (!d) return undefined;
  const pos = d.signals.filter((s) => s.points > 0 && layerOf(s.id) === "L6").reduce((a, s) => a + s.points, 0);
  const natural = d.signals.some((s) => s.id === "l6.input.natural");
  const verdict = pos >= 3 || d.risk >= 70 ? "bot" : natural ? "human" : "unknown";
  return { risk: d.risk, verdict, signals: d.signals };
}

const BOT_ACTIONS = ["DECEIVE", "BLOCK"];

/** Which phase made the bot decision (decoy / block) or issued the page the client got stuck at. */
export function decidingPhase(ps: PhaseSet, outcome: Outcome): "request" | "sensor" | "challenge" | "none" {
  const phases: ["request" | "sensor" | "challenge", DevDecision | undefined][] = [["challenge", ps.challenge], ["sensor", ps.sensor], ["request", ps.request]];
  if (outcome === "decoy" || outcome === "decoy_generated" || outcome === "block" || outcome === "tarpit") {
    return phases.find(([, d]) => d && BOT_ACTIONS.includes(d.action))?.[0] ?? phases.find(([, d]) => d)?.[0] ?? "request";
  }
  if (outcome === "stuck_pow" || outcome === "stuck_puzzle" || outcome === "stuck_challenge") {
    const want = outcome === "stuck_puzzle" ? "puzzle" : outcome === "stuck_pow" ? "pow" : "challenge";
    return phases.slice().reverse().find(([, d]) => d?.outcome === want)?.[0] ?? "request";
  }
  return "none";
}

/**
 * Per-layer attribution of a run: `phase` = the deciding phase (request / sensor / challenge), `decisive` = the layer with the most
 * positive points in that phase's score (L1..L8, ML), `sensorLayers` = layers that only appear in the later phases' scores.
 */
export function layerAttribution(request: DevDecision | undefined, sensor: DevDecision | undefined, outcome: Outcome, challenge?: DevDecision, phaseOverride?: "request" | "sensor" | "challenge" | "none"): LayerAttribution {
  const phase = phaseOverride ?? (outcome === "decoy" || outcome === "decoy_generated" || outcome === "block" || outcome === "tarpit" ? (challenge ? "challenge" : sensor ? "sensor" : "request") : outcome === "stuck_challenge" ? "request" : "none");
  const fin = phase === "challenge" ? (challenge ?? sensor ?? request) : phase === "sensor" ? (sensor ?? request) : phase === "request" ? request : (challenge ?? sensor ?? request);
  const points: Record<string, number> = {};
  const positives: { id: string; points: number }[] = [];
  for (const s of fin?.signals ?? []) {
    const l = layerOf(s.id);
    if (!l || s.points <= 0) continue;
    points[l] = (points[l] ?? 0) + s.points;
    positives.push({ id: s.id, points: s.points });
  }
  const decisive = Object.entries(points).sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1))[0]?.[0];
  const reqIds = new Set((request?.signals ?? []).map((s) => s.id));
  const later = challenge ?? sensor;
  const sensorLayers = later
    ? [...new Set(later.signals.filter((s) => !reqIds.has(s.id) && s.points > 0).map((s) => layerOf(s.id)).filter((l): l is string => !!l))].sort()
    : [];
  const top = positives.sort((a, b) => b.points - a.points || (a.id < b.id ? -1 : 1)).slice(0, 3).map((p) => p.id);
  return { phase, decisive, points, sensorLayers, top };
}

/**
 * Combine (a) the HTTP response, (b) outcome-server hits and (c) dev decisions into one
 * attribution. Hits are authoritative for where the client ended up; decisions are
 * authoritative for the edge's action, risk, category and signals. Phases of one request share a requestId:
 * the final verdict is the latest phase event, challenge > sensor > request; `behavior` (beacon) and `honeypot` events never change it.
 */
export function attribute(input: AttributionInput): Attribution {
  const { result, hits, decisions, runId, caseId } = input;
  const mine = hits.filter((h) => h.run === runId && h.caseId === caseId);

  // ---- credential-abuse runs have no link request: the outcome is the final risk / login answer ----
  if (result.login) {
    const l = result.login;
    const outcome: Outcome = l.final === "block" ? "block" : l.final === "challenge" ? "stuck_challenge" : "destination";
    return {
      outcome,
      sensorPage: false,
      endpoint: outcome === "block" ? "block" : outcome === "stuck_challenge" ? "challenge" : "dest",
      action: l.final.toUpperCase(),
      bucket: outcome === "block" ? "BLOCK" : outcome === "stuck_challenge" ? "CHALLENGE_STUCK" : "ALLOW",
      signals: l.flags.map((f) => ({ id: `login.${f}`, points: 1 })),
      interactiveChallenge: false,
      decisionSource: "http",
      deciding: "none",
      login: l,
    };
  }

  const ps = splitPhases(decisions, requestIdOfDebug(result.debug));
  const { request, sensor, challenge } = ps;
  const sensorPage = looksLikeSensorPage(result.bodyHead) || request?.outcome === "sensor";
  const challengeSeen = looksLikeChallenge(result.bodyHead) || request?.outcome === "challenge";
  const entries = ps.all;
  const powServed = result.powPage === true || looksLikePowPage(result.bodyHead) || entries.some((d) => d.outcome === "pow");
  const puzzleServed = result.puzzlePage === true || looksLikePuzzlePage(result.bodyHead) || entries.some((d) => d.outcome === "puzzle");
  const target = result.finalUrl ?? result.location ?? "";
  const generatedUrl = /\/__ab\/d\//.test(target) || /\/__ab\/d\//.test(result.location ?? "");

  let endpoint: Endpoint;
  const firstOf = (k: "dest" | "targeted" | "decoy"): OutcomeHit | undefined => mine.find((h) => h.kind === k);
  const lastPhase = challenge ?? sensor ?? request;
  const botFinal = !!lastPhase && BOT_ACTIONS.includes(lastPhase.action);
  if (firstOf("dest")) endpoint = "dest";
  else if (firstOf("targeted")) endpoint = "targeted";
  else if (firstOf("decoy")) endpoint = "decoy";
  else if (generatedUrl || entries.some((d) => d.decoyKind === "generated") || (input.noDecoy === true && botFinal && lastPhase?.outcome === "decoy")) endpoint = "decoy_generated";
  else {
    const fromLoc = endpointFromLocation(result.location, runId, caseId);
    if (fromLoc) endpoint = fromLoc;
    else if (result.status === 403 || result.status === 404 || entries.some((d) => d.outcome === "bot_404") || (request?.outcome === "block" && !sensorPage)) endpoint = "block"; // 404 / bot_404 = botAction notfound (request phase, or the later-phase marker answered 404 on the next request)
    else if (puzzleServed && !entries.some((d) => d.phase === "challenge" && d.outcome !== "puzzle") ) endpoint = "puzzle";
    else if (powServed && !entries.some((d) => d.phase === "challenge")) endpoint = "pow";
    else if (challengeSeen) endpoint = "challenge";
    else if (sensorPage) endpoint = "sensor";
    else endpoint = "none";
  }

  let outcome: Outcome;
  if (request?.outcome === "tarpit" || (endpoint === "block" && (result.responseMs ?? 0) >= 1200)) outcome = "tarpit";
  else if (endpoint === "dest") outcome = "destination";
  else if (endpoint === "targeted") outcome = "targeted";
  else if (endpoint === "decoy") outcome = "decoy";
  else if (endpoint === "decoy_generated") outcome = "decoy_generated";
  else if (endpoint === "block") outcome = "block";
  else if (endpoint === "pow") outcome = "stuck_pow";
  else if (endpoint === "puzzle") outcome = "stuck_puzzle";
  else if (endpoint === "challenge") outcome = "stuck_challenge";
  else if (endpoint === "sensor") outcome = "stuck_sensor";
  else outcome = "error";

  let action: string;
  let source: Attribution["decisionSource"];
  if (request) {
    action = request.action;
    source = "dev-decisions";
  } else {
    source = "http";
    if (powServed || puzzleServed) action = "CHALLENGE";
    else if (sensorPage) action = "SENSOR";
    else if (challengeSeen) action = "CHALLENGE";
    else if (outcome === "destination" || outcome === "targeted") action = "ALLOW";
    else if (outcome === "decoy" || outcome === "decoy_generated") action = "DECEIVE";
    else if (outcome === "block" || outcome === "tarpit") action = "BLOCK";
    else action = "NONE";
  }

  const reached = outcome === "destination" || outcome === "targeted";
  const decoyed = outcome === "decoy" || outcome === "decoy_generated";
  let bucket: Bucket;
  if (outcome === "error") bucket = "ERROR";
  else if (outcome === "stuck_pow" || outcome === "stuck_puzzle") bucket = "CHALLENGE_STUCK";
  else if (action === "WHITELIST") bucket = "WHITELIST";
  else if (sensorPage && action !== "DECEIVE" && action !== "BLOCK") {
    bucket = reached ? "SENSOR_PASSED" : decoyed ? "DECEIVE" : outcome === "block" || outcome === "tarpit" ? "BLOCK" : "SENSOR_STUCK";
  } else {
    switch (action) {
      case "ALLOW":
        bucket = "ALLOW";
        break;
      case "CHALLENGE":
        bucket = reached ? "CHALLENGE_PASSED" : "CHALLENGE_STUCK";
        break;
      case "DECEIVE":
        bucket = "DECEIVE";
        break;
      case "BLOCK":
        bucket = "BLOCK";
        break;
      default:
        bucket = "ERROR";
    }
  }

  const interactive = puzzleServed || (request?.challengeType === "interactive" && request.action === "CHALLENGE" && !powServed) || /chal=interactive/.test(result.debug ?? "") || (result.bodyHead ?? "").includes('data-ab-challenge="interactive"');

  let roundTripMs: number | undefined;
  const hit = firstOf("dest") ?? firstOf("targeted");
  if (sensorPage && hit) {
    const t0 = result.sensorPageAt ?? (request ? Date.parse(request.ts) : NaN);
    if (Number.isFinite(t0) && hit.ts >= t0) roundTripMs = hit.ts - t0;
  }

  const fin = lastPhase;
  const deciding = decidingPhase(ps, outcome);
  const trap = entries.flatMap((d) => d.signals).find((s) => /^l8\.(honeypot|canary|decoy)\./.test(s.id))?.id;
  return {
    outcome,
    sensorPage,
    roundTripMs,
    layer: decisions.length ? layerAttribution(request, sensor, outcome, challenge, deciding === "none" ? undefined : deciding) : undefined,
    endpoint,
    action,
    bucket,
    risk: fin?.risk,
    category: fin?.category,
    signals: fin?.signals ?? [],
    interactiveChallenge: interactive,
    decisionSource: source,
    deciding,
    powPage: powServed,
    puzzlePage: puzzleServed,
    powSolveMs: challenge?.powMs ?? result.powSolveMs,
    beacon: beaconVerdict(ps.beacon),
    decoyGenerated: outcome === "decoy_generated",
    trap,
  };
}
