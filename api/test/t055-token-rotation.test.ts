import { describe, expect, it } from "vitest";
import { signCid, verifyCidAny } from "../src/lib/cid.js";

// T-055: AB_TOKEN_KEY rotation window for click ids (docs/runbook.md, "Key rotation").
const OLD = "old-token-key-0123456789abcdef";
const NEW = "new-token-key-fedcba9876543210";

describe("click id verification across a token key rotation", () => {
  const oldCid = signCid(OLD, "req-1");
  it("accepts a click id signed with the previous key while AB_TOKEN_KEY_PREV is set", () => {
    expect(verifyCidAny([NEW, OLD], oldCid)).toBe("req-1");
    expect(verifyCidAny([NEW, OLD], signCid(NEW, "req-2"))).toBe("req-2");
  });
  it("rejects it once the window is closed, and rejects forgeries in any case", () => {
    expect(verifyCidAny([NEW, undefined], oldCid)).toBeNull();
    expect(verifyCidAny([NEW, OLD], `${oldCid.split(".")[0]}.AAAAAAAAAAAAAAAA`)).toBeNull();
    expect(verifyCidAny([NEW, OLD], "garbage")).toBeNull();
  });
});

import { assertProductionSecrets, loadConfig } from "../src/config.js";

describe("production start-up refuses the published dev secrets (T-055)", () => {
  const strong = { AB_IP_HASH_KEY: "x".repeat(32), AB_TOKEN_KEY: "y".repeat(32), AB_SESSION_SECRET: "z".repeat(32), AB_CLICKHOUSE_PASSWORD: "p".repeat(20) };
  it("throws in prod on any default secret", () => {
    expect(() => assertProductionSecrets(loadConfig({ AB_ENV: "prod" }))).toThrow(/AB_IP_HASH_KEY, AB_TOKEN_KEY, AB_SESSION_SECRET, AB_CLICKHOUSE_PASSWORD/);
    expect(() => assertProductionSecrets(loadConfig({ AB_ENV: "prod", ...strong, AB_SESSION_SECRET: "dev-only-session-secret-change-me-0123456789" }))).toThrow(/AB_SESSION_SECRET/);
  });
  it("accepts a fully configured prod and any dev config", () => {
    expect(() => assertProductionSecrets(loadConfig({ AB_ENV: "prod", ...strong }))).not.toThrow();
    expect(() => assertProductionSecrets(loadConfig({}))).not.toThrow();
  });
});
