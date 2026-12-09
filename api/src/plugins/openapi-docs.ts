import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import fp from "fastify-plugin";

const here = dirname(fileURLToPath(import.meta.url));

/** Locate contracts/openapi.yaml: AB_OPENAPI_PATH, else walk up from this file. */
function findSpec(override?: string): string | null {
  if (override) return resolve(override);
  let dir = here;
  for (let i = 0; i < 6; i++) {
    const p = join(dir, "contracts", "openapi.yaml");
    if (existsSync(p)) return p;
    dir = dirname(dir);
  }
  return null;
}

const DOCS_HTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>ANTIBOT API</title>
<meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body><redoc spec-url="/v1/openapi.yaml"></redoc>
<script src="https://cdn.jsdelivr.net/npm/redoc@2.1.5/bundles/redoc.standalone.js"></script></body></html>`;

/** Serves `/v1/openapi.yaml` (the contract) and `/docs` (Redoc UI). */
export default fp(
  async (app) => {
    const specPath = findSpec(app.config.AB_OPENAPI_PATH);
    app.get("/v1/openapi.yaml", async (_req, reply) => {
      if (!specPath) return reply.code(404).send({ error: { code: "not_found", message: "Spec not available", details: {} } });
      const body = await readFile(specPath, "utf8");
      return reply.type("application/yaml; charset=utf-8").header("cache-control", "public, max-age=300").send(body);
    });
    app.get("/docs", async (_req, reply) =>
      reply
        .type("text/html; charset=utf-8")
        .header(
          "content-security-policy",
          "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net blob:; worker-src blob:; " +
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; " +
            "img-src 'self' data: https:; connect-src 'self'",
        )
        .send(DOCS_HTML),
    );
  },
  { name: "openapi-docs" },
);
