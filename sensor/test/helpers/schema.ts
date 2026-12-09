import { Ajv2020 } from "ajv/dist/2020.js";
import addFormatsMod from "ajv-formats";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

export const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const read = (p: string): unknown => JSON.parse(readFileSync(join(repoRoot, p), "utf8"));

const ajv = new Ajv2020({ allErrors: true, strict: false });
type AddFormats = (a: Ajv2020) => unknown;
const addFormats = ((addFormatsMod as unknown as { default?: AddFormats }).default ?? addFormatsMod) as unknown as AddFormats;
addFormats(ajv);
ajv.addSchema(read("contracts/schemas/sensor-payload.schema.json") as object);
ajv.addSchema(read("contracts/schemas/sensor-envelope.schema.json") as object);

const payloadValidate = ajv.getSchema("https://antibot.dev/schemas/sensor-payload.schema.json")!;
const envelopeValidate = ajv.getSchema("https://antibot.dev/schemas/sensor-envelope.schema.json")!;

/** Validate a decoded payload against the contract schema; returns error strings (empty = valid). */
export function validatePayload(p: unknown): string[] {
  if (payloadValidate(p)) return [];
  return (payloadValidate.errors ?? []).map((e) => `${e.instancePath} ${e.message}`);
}

/** Validate a wire envelope against the contract schema. */
export function validateEnvelope(e: unknown): string[] {
  if (envelopeValidate(e)) return [];
  return (envelopeValidate.errors ?? []).map((x) => `${x.instancePath} ${x.message}`);
}

export const readJson = read;
