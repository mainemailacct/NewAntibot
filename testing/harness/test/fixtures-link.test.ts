import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { buildLinkConfig } from "../src/link-fixtures.js";
import { SCENARIOS } from "../src/profiles.js";

const require = createRequire(import.meta.url);
const Ajv = require("ajv/dist/2020").default as new (o: object) => { compile: (s: object) => ((d: unknown) => boolean) & { errors?: unknown } };
const addFormats = require("ajv-formats") as (a: unknown) => void;

describe("buildLinkConfig", () => {
  const schema = JSON.parse(readFileSync(resolve(import.meta.dirname, "../../../contracts/schemas/link-config.schema.json"), "utf8")) as object;
  const ajv = new Ajv({ strict: false, allErrors: true });
  addFormats(ajv);
  const validate = ajv.compile(schema);

  it.each(SCENARIOS)("validates against link-config.schema.json (%o)", (scenario) => {
    const cfg = buildLinkConfig({ slug: "tabc001", runId: "abc", scenario, outcomeBase: "http://localhost:7070", orgId: "org-1" });
    expect(validate(JSON.parse(JSON.stringify(cfg))), JSON.stringify(validate.errors)).toBe(true);
    expect((cfg.protection as { sensor?: string }).sensor).toBe(scenario.sensor);
    expect(cfg.targeting).toHaveLength(scenario.targeted ? 1 : 0);
    expect(cfg.destinationUrl).toBe("http://localhost:7070/dest/abc/tabc001");
    expect(cfg.protection.decoyUrl).toBe(scenario.m3?.noDecoy ? undefined : "http://localhost:7070/decoy/abc/tabc001");
    expect((cfg as { canary?: boolean }).canary).toBe(scenario.m3?.canary ? true : undefined);
    expect((cfg as { tracking?: { beacon: boolean } }).tracking?.beacon).toBe(scenario.m3?.tracking ? scenario.m3.tracking.beacon : undefined);
    expect(cfg.host).toBe("_default");
    expect(cfg.protection.mode).toBe(scenario.mode);
  });
});
