/** Shared types for the harness. */

export type Expected = "bot" | "human" | "verified";
export type Mode = "strict" | "balanced" | "permissive";
export type ChallengeType = "none" | "invisible" | "pow" | "interactive" | "captcha";
export type Group = "tool" | "automation" | "ip" | "human" | "verified" | "credential";
export type SensorSetting = "auto" | "always" | "adaptive" | "off";
export type BotAction = "decoy" | "block" | "tarpit" | "notfound";

/**
 * Report class of a profile that stands in for humans (M2). Only `normal`, `privacy` and `nojs`
 * are real, non-automated browsers and feed the headline false-positive rate. `automation`
 * (M1 Playwright "scripted humans") is expected to be detected; `probe` is a header-only client.
 */
export type HumanClass = "normal" | "privacy" | "nojs" | "automation" | "probe";

/** Final outcome of one run (M2 two-phase world). */
export type Outcome =
  | "destination"
  | "targeted"
  | "decoy"
  | "decoy_generated"
  | "tarpit"
  | "block"
  | "stuck_sensor"
  | "stuck_challenge"
  | "stuck_pow"
  | "stuck_puzzle"
  | "error";

/** How a profile's "detected" is judged (default: the redirect never reached the destination). */
export type DetectVia = "redirect" | "beacon" | "login";

/** Optional M3 behaviours of a scenario's link (architecture 16.6, 16.4). */
export interface ScenarioM3 {
  /** `tracking: {clickId, clickIdParam: "ab_cid", beacon}` on the link. */
  tracking?: { clickId: boolean; beacon: boolean };
  /** `canary: true` on the link (hidden on the operator's site; any click is a bot). */
  canary?: boolean;
  /** Leave the link without any decoy URL: the edge falls back to the generated decoy (/__ab/d/<seed>). */
  noDecoy?: boolean;
  /** The edge env AB_BOTAUTH_TRUSTED contains (on) or does not contain (off) the harness key-directory host. */
  botAuth?: "on" | "off";
}

/** One protection scenario (mode, challengeType, sensor, bot action). */
export interface Scenario {
  id: string;
  mode: Mode;
  challengeType: ChallengeType;
  /** protection.sensor written into the link (section 15.7); omitted = edge default (auto). */
  sensor?: SensorSetting;
  /** protection.botAction (default decoy). */
  botAction?: BotAction;
  /** Add a catch-all targeting rule pointing at the /targeted/ outcome URL. */
  targeted?: boolean;
  /** Only selected when named explicitly (not part of the default matrix). */
  optIn?: boolean;
  /** "m3" scenarios (ids `m3-...`) are selected by name, the prefix `m3` or `--scenarios m3`; never part of the default matrix. */
  set?: "m3";
  m3?: ScenarioM3;
}

/** What a client runner reports back about the first response it saw. */
export interface ClientResult {
  /** HTTP status of the first response (undefined for browsers we cannot instrument / on error). */
  status?: number;
  /** Location header of the first response, when present. */
  location?: string;
  /** X-AB-Debug header value of the first response. */
  debug?: string;
  /** First bytes of the first response body (used to detect interstitials). */
  bodyHead?: string;
  /** Final URL for browsers that follow redirects. */
  finalUrl?: string;
  /** Free-form error text when the client failed. */
  error?: string;
  /** Wall-clock ms the client run took. */
  durationMs?: number;
  /** Client-side epoch ms at which the first (sensor) page response arrived, when instrumented. */
  sensorPageAt?: number;
  /** Client-side ms from first response to completion of the response (tarpit detection). */
  responseMs?: number;
  /** A PoW / puzzle page was observed by the client (fallback when no decisions are available). */
  powPage?: boolean;
  puzzlePage?: boolean;
  /** Client-measured PoW solve time (native or in-page), ms. */
  powSolveMs?: number;
  /** Web Bot Auth: the client signed this request. */
  signed?: boolean;
  /** Beacons the client sent (beacon-forger): cid + whether the cid was a real one. */
  beacons?: { real: number; forged: number; replayed: number };
  /** Credential-abuse runs: summary of the risk answers / platform login answers. */
  login?: LoginSummary;
}

/** Summary of a credential-abuse run (risk API or platform login). */
export interface LoginSummary {
  target: "risk" | "platform";
  attempts: number;
  /** Attempts answered with a non-allow action / a flag / HTTP 429. */
  flagged: number;
  /** 1-based index of the first flagged / limited attempt. */
  firstFlagAt?: number;
  /** Final answer: the worst action seen in the last third of the run. */
  final: "allow" | "challenge" | "block";
  flags: string[];
  /** Distinct accounts / passwords tried. */
  accounts: number;
}

export interface CaseContext {
  /** Full URL of the protected link on the edge. */
  url: string;
  /** Edge base URL (scheme://host:port). */
  edgeBase: string;
  slug: string;
  caseId: string;
  runId: string;
  /** Test client IP for X-AB-Test-Client-IP, if the profile defines one. */
  testIp?: string;
  /** URL of the outcome-server landing page for this case. */
  landingUrl: string;
  /** Hostname the container clients should use to reach the host. */
  dockerHost: string;
  /** Harness root directory (testing/harness). */
  root: string;
  timeoutMs: number;
  /** Scenario of this case (m3 flags etc.). */
  scenario: Scenario;
  /** Linger (ms) a browser should stay on the destination so the landing beacon is sent (tracking.beacon scenarios). */
  lingerMs: number;
  /** Shared services started by the runner (Web Bot Auth key directories, API endpoint for credential profiles). */
  services: HarnessServices;
  /** Resolves once an outcome-server hit for this case arrives (or timeout). */
  waitForHit: (ms: number) => Promise<OutcomeHit | undefined>;
  log: (msg: string) => void;
}

/** Services the runner offers to profiles (see ClientProfile.needs). */
export interface HarnessServices {
  botauth?: { trusted: BotAuthAgent; untrusted: BotAuthAgent; trustedEnv: "on" | "off" };
  /** API base (e.g. http://localhost:4000) and API key (scope risk:write) for the credential profiles; platform login uses the base only. */
  api?: { base: string; key?: string; platformLogin: boolean };
}

/** One Web Bot Auth agent served by the harness key directory. */
export interface BotAuthAgent {
  /** `host:port` of the key directory, as it appears in Signature-Agent and in AB_BOTAUTH_TRUSTED. */
  host: string;
  /** `https://host` */
  origin: string;
  keyid: string;
  sign: (authority: string, opts?: { created?: number; expires?: number; wrongKey?: boolean }) => Record<string, string>;
}

export interface ProfileAvailability {
  ok: boolean;
  reason?: string;
}

export interface ClientProfile {
  id: string;
  label: string;
  expected: Expected;
  /** Bot category (e.g. "http_tool", "headless_browser", "datacenter"); "human" for humans. */
  category: string;
  group: Group;
  /** IP profile ids (see ip-data.ts) supplying X-AB-Test-Client-IP; rotated per iteration. */
  ips?: string[];
  /** True for scripted-but-headed humans (automation flags present). */
  humanScripted?: boolean;
  /** Report class for human-standing profiles (see HumanClass). */
  humanClass?: HumanClass;
  /** Test-IP class (residential/mobile/datacenter) for report splits. */
  ipClass?: string;
  /** Real browser that executes the sensor (sensor round-trip stats apply). */
  browser?: boolean;
  /** Which detection layer is expected to catch this bot (metadata for the per-layer table). */
  expectedLayer?: string;
  /** Needs a visible window / serial execution. */
  serial?: boolean;
  /** Opens a visible browser window. Headed profiles are skipped unless --allow-headed is passed. */
  headed: boolean;
  /** Estimated wall seconds per case (used for the headed-batch estimate; default 15 headed / 4 otherwise). */
  estSeconds?: number;
  /** Services this profile needs from the runner. */
  needs?: ("botauth" | "api")[];
  /** How "detected" is judged (default redirect). */
  detectVia?: DetectVia;
  /** Pin the simulated IP of every iteration to the first of the class (one machine, one IP: fix-list item 20). */
  pinIp?: boolean;
  /** Only run when --manual is passed. */
  manual?: boolean;
  /** Restrict to these scenario ids (default: all). */
  scenarios?: string[];
  /** Cap repeat count for slow profiles. */
  maxN?: number;
  /** Probe whether the profile can run on this host. */
  probe: (root: string) => Promise<ProfileAvailability>;
  run: (ctx: CaseContext) => Promise<ClientResult>;
}

/** One hit recorded by the outcome server. */
export interface OutcomeHit {
  kind: "dest" | "decoy" | "targeted" | "landing";
  run: string;
  caseId: string;
  ts: number;
  /** Click id (`ab_cid`) carried by the destination request, when the link has tracking. */
  cid?: string;
  /** Raw UA header, kept only in memory (never logged/written). */
  ua?: string;
}

export interface DecisionSignal {
  id: string;
  points: number;
  detail?: string;
}

/** Entry from GET /__ab/dev/decisions (architecture section 12). */
export interface DevDecision {
  requestId: string;
  ts: string;
  slug: string;
  action: string;
  outcome?: string;
  risk: number;
  category?: string;
  destinationHost?: string;
  challengeType?: string;
  signals: DecisionSignal[];
  degraded?: string[];
  /** "request" (default), "sensor" (15.13), "challenge" or "beacon" (16.1). */
  phase?: "request" | "sensor" | "challenge" | "beacon";
  /** "decision" (default), "behavior" (beacon) or "honeypot" (16.8). */
  eventType?: string;
  /** Server-side PoW time (issue -> verify), ms. */
  powMs?: number;
  kid?: string;
  modelLogOdds?: number;
  /** "generated" when the decoy was the edge's generated page. */
  decoyKind?: string;
  /** Free-text reasons (e.g. "escalated by l3.auto.cdp"). */
  reasons?: string[];
  deviceHash?: string;
  sensorMs?: number;
}

export type Endpoint = "dest" | "targeted" | "decoy" | "decoy_generated" | "block" | "challenge" | "sensor" | "pow" | "puzzle" | "none";
export type Bucket =
  | "ALLOW"
  | "WHITELIST"
  | "CHALLENGE_PASSED"
  | "CHALLENGE_STUCK"
  | "SENSOR_PASSED"
  | "SENSOR_STUCK"
  | "DECEIVE"
  | "BLOCK"
  | "ERROR";

/** Which phase / layers decided a run (from the dev decisions endpoint). */
export interface LayerAttribution {
  /** "request" = decided by phase-1 signals; "sensor" = sensor phase; "none" = reached destination / unknown. */
  phase: "request" | "sensor" | "challenge" | "none";
  /** Layer ("L1".."L8", "ML") with the most positive points in the deciding score, or undefined. */
  decisive?: string;
  /** Positive points per layer in the deciding score. */
  points: Record<string, number>;
  /** Layers of signals that only appear in the sensor-phase score. */
  sensorLayers: string[];
  /** Top positive signals of the deciding score. */
  top: string[];
}

export interface Attribution {
  /** Final outcome (M2 classification). */
  outcome: Outcome;
  /** Sensor interstitial (script under /__ab/s/) was served. */
  sensorPage: boolean;
  /** Epoch ms from the sensor page request until the destination hit (browsers only). */
  roundTripMs?: number;
  layer?: LayerAttribution;
  endpoint: Endpoint;
  action: string;
  bucket: Bucket;
  risk?: number;
  category?: string;
  signals: DecisionSignal[];
  interactiveChallenge: boolean;
  decisionSource: "dev-decisions" | "http";
  /** Phase whose score is the final verdict (challenge > sensor > request). */
  deciding?: "request" | "sensor" | "challenge" | "none";
  /** A PoW / puzzle page was served to this client. */
  powPage?: boolean;
  puzzlePage?: boolean;
  /** PoW solve time: server-side pow_ms of the challenge decision, else the client's own measure. */
  powSolveMs?: number;
  /** Post-hoc landing beacon verdict (behavior event, never changes the redirect). */
  beacon?: BeaconVerdict;
  /** The generated decoy page (/__ab/d/...) was the decoy. */
  decoyGenerated?: boolean;
  /** An l8.honeypot / canary / decoy flag fired. */
  trap?: string;
  login?: LoginSummary;
}

/** Post-hoc beacon verdict (harness heuristic: risk >= 70 or >= 3 positive L6 points = bot, an l6.input.natural = human). */
export interface BeaconVerdict {
  risk: number;
  verdict: "bot" | "human" | "unknown";
  signals: DecisionSignal[];
}

/** A simulated conversion (pixel or postback) sent for a run that carried a click id. */
export interface ConversionRecord {
  source: "pixel" | "postback";
  value: number;
  currency: string;
  /** HTTP status of the pixel / postback answer. */
  status: number;
}

export interface CaseRecord {
  caseId: string;
  slug: string;
  profileId: string;
  scenarioId: string;
  iteration: number;
  expected: Expected;
  category: string;
  group: Group;
  humanScripted: boolean;
  humanClass?: HumanClass;
  ipClass?: string;
  browser: boolean;
  expectedLayer?: string;
  headed?: boolean;
  detectVia?: DetectVia;
  conversion?: ConversionRecord;
  attribution: Attribution;
  status?: number;
  location?: string;
  error?: string;
  durationMs: number;
}
