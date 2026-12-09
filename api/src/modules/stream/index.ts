import type { FastifyPluginAsync } from "fastify";
import type { Config } from "../../config.js";
import { useServices } from "../../clickhouse/services.js";
import { SseClient, StreamHub } from "./hub.js";

const hubs = new WeakMap<Config, StreamHub>();

/** The live-stream hub of an app built from `config` (diagnostics / tests). */
export function getStreamHub(config: Config): StreamHub | undefined {
  return hubs.get(config);
}

/** `GET /v1/stream/decisions` - org-scoped SSE of decision events. */
const plugin: FastifyPluginAsync = async (app) => {
  const { nats } = useServices(app);
  const hub = new StreamHub(nats, app.config.AB_EVENTS_DECISION_SUBJECT);
  hubs.set(app.config, hub);
  app.addHook("onClose", async () => hub.closeAll());

  app.get("/stream/decisions", { preHandler: app.authenticate }, async (req, reply) => {
    const raw = reply.raw;
    const client = new SseClient(req.auth.orgId, raw, app.config.AB_SSE_BUFFER);
    try {
      await hub.add(client);
    } catch (err) {
      req.log.error({ err }, "sse: nats unavailable");
      return reply
        .code(503)
        .send({ error: { code: "unavailable", message: "Live stream unavailable", details: {} } });
    }
    reply.hijack();
    raw.writeHead(200, {
      "content-type": "text/event-stream; charset=utf-8",
      "cache-control": "no-cache, no-transform",
      connection: "keep-alive",
      "x-accel-buffering": "no",
    });
    raw.write(": connected\n\n");
    const hb = setInterval(() => {
      if (!raw.writableEnded) raw.write(": hb\n\n");
    }, app.config.AB_SSE_HEARTBEAT_MS);
    let done = false;
    const cleanup = () => {
      if (done) return;
      done = true;
      clearInterval(hb);
      hub.remove(client);
      if (!raw.writableEnded) raw.end();
    };
    req.raw.on("close", cleanup);
    raw.on("close", cleanup);
    raw.on("error", cleanup);
  });
};

export default plugin;
