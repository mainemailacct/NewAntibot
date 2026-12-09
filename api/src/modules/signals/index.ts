import type { FastifyPluginAsync } from "fastify";
import { loadCatalog } from "../../lib/catalog.js";

/** `GET /v1/signals` - the signal catalogue (contracts/signal-catalog.json), loaded once at startup, served with an ETag. */
const plugin: FastifyPluginAsync = async (app) => {
  const catalog = loadCatalog(app.config.AB_SIGNAL_CATALOG_PATH);

  app.get("/signals", { preHandler: app.authenticate }, async (req, reply) => {
    reply.header("etag", catalog.etag).header("cache-control", "private, max-age=300");
    const inm = req.headers["if-none-match"];
    if (typeof inm === "string" && inm.split(",").some((t) => t.trim().replace(/^W\//, "") === catalog.etag)) {
      return reply.code(304).send();
    }
    return reply.type("application/json; charset=utf-8").send(catalog.json);
  });
};

export default plugin;
