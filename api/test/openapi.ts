import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Ajv2020 } from "ajv/dist/2020.js";
import _addFormats from "ajv-formats";
const addFormats = _addFormats as unknown as typeof _addFormats.default;
import type { LightMyRequestResponse } from "fastify";
import { parse } from "yaml";

const here = dirname(fileURLToPath(import.meta.url));
export const SPEC_PATH = join(here, "..", "..", "contracts", "openapi.yaml");

type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
export const spec = parse(readFileSync(SPEC_PATH, "utf8")) as Json;

const ajv = new Ajv2020({ strict: false, allErrors: true });
addFormats(ajv);
ajv.addSchema(spec, "oa");

const deref = (o: Json): Json => {
  let cur = o;
  while (cur.$ref) {
    const parts = String(cur.$ref).replace(/^#\//, "").split("/");
    cur = parts.reduce<Json>((acc, p) => acc[p.replace(/~1/g, "/").replace(/~0/g, "~")], spec);
  }
  return cur;
};

/** Validate an inject() response against the OpenAPI response schema for (path template, method, status). */
export function checkResponse(path: string, method: string, res: LightMyRequestResponse): void {
  const op = spec.paths[path]?.[method];
  if (!op) throw new Error(`operation not in spec: ${method} ${path}`);
  const resp = op.responses[String(res.statusCode)];
  if (!resp) throw new Error(`status ${res.statusCode} is not documented for ${method.toUpperCase()} ${path}`);
  const content = deref(resp).content?.["application/json"];
  if (!content) return;
  const schema = content.schema as Json;
  const target = schema.$ref ? { $ref: `oa${schema.$ref}` } : schema;
  const validate = ajv.compile(target);
  if (!validate(res.json())) {
    throw new Error(`${method.toUpperCase()} ${path} ${res.statusCode} violates the contract: ${ajv.errorsText(validate.errors)}`);
  }
}

/** Every [method, path] operation in the spec whose tag is in `tags`. */
export function operations(tags: string[]): { method: string; path: string; operationId: string }[] {
  const out: { method: string; path: string; operationId: string }[] = [];
  for (const [path, item] of Object.entries<Json>(spec.paths)) {
    for (const method of ["get", "post", "patch", "put", "delete"]) {
      const op = item[method];
      if (op && (op.tags as string[]).some((x) => tags.includes(x))) {
        out.push({ method, path, operationId: op.operationId });
      }
    }
  }
  return out;
}
