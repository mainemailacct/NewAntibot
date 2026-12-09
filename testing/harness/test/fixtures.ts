import type { CaseRecord, Bucket, DecisionSignal, Expected, Endpoint, Group, HumanClass, Outcome } from "../src/types.js";

/** Build a CaseRecord for report-math tests. */
export function rec(o: {
  profile?: string;
  scenario?: string;
  expected: Expected;
  bucket: Bucket;
  endpoint: Endpoint;
  category?: string;
  group?: Group;
  interactive?: boolean;
  signals?: DecisionSignal[];
  scripted?: boolean;
  outcome?: Outcome;
  sensorPage?: boolean;
  rt?: number;
  humanClass?: HumanClass;
  browser?: boolean;
}): CaseRecord {
  return {
    caseId: "c",
    slug: "s",
    profileId: o.profile ?? "p",
    scenarioId: o.scenario ?? "balanced-invisible",
    iteration: 0,
    expected: o.expected,
    category: o.category ?? (o.expected === "human" ? "human" : "http_tool"),
    group: o.group ?? (o.expected === "human" ? "human" : "tool"),
    humanScripted: o.scripted ?? false,
    browser: o.browser ?? false,
    humanClass: o.humanClass,
    attribution: {
      outcome: o.outcome ?? (o.bucket === "ERROR" ? "error" : o.endpoint === "dest" ? "destination" : o.endpoint === "targeted" ? "targeted" : o.endpoint === "decoy" ? "decoy" : o.endpoint === "block" ? "block" : o.endpoint === "challenge" ? "stuck_challenge" : o.endpoint === "sensor" ? "stuck_sensor" : "error"),
      sensorPage: o.endpoint === "sensor" || (o.sensorPage ?? false),
      roundTripMs: o.rt,
      endpoint: o.endpoint,
      action: o.bucket,
      bucket: o.bucket,
      signals: o.signals ?? [],
      interactiveChallenge: o.interactive ?? false,
      decisionSource: "dev-decisions",
    },
    durationMs: 1,
  };
}
