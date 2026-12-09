import type { FastifyInstance } from "fastify";
import QRCode from "qrcode";
import { pageQuery } from "../../lib/pagination.js";
import {
  linkCreateSchema,
  linkListQuery,
  linkUpdateSchema,
  qrQuery,
} from "./schemas.js";
import {
  createLink,
  deleteLink,
  getLink,
  getLinkRow,
  listLinks,
  shortUrl,
  updateLink,
} from "./service.js";

interface IdParams {
  id: string;
}

export default async function linksModule(app: FastifyInstance): Promise<void> {
  const { ctx } = app;
  const read = { preHandler: [app.authenticate] };
  const write = { preHandler: [app.authenticate, app.requireRole("member")] };

  app.get("/links", read, async (req) => {
    const q = { ...pageQuery.parse(req.query), ...linkListQuery.parse(req.query) };
    return listLinks(ctx, req.auth, q);
  });

  app.post("/links", write, async (req, reply) => {
    const link = await createLink(ctx, req.auth, linkCreateSchema.parse(req.body));
    return reply.code(201).send(link);
  });

  app.get<{ Params: IdParams }>("/links/:id", read, async (req) => getLink(ctx, req.auth, req.params.id));

  app.patch<{ Params: IdParams }>("/links/:id", write, async (req) =>
    updateLink(ctx, req.auth, req.params.id, linkUpdateSchema.parse(req.body)),
  );

  app.delete<{ Params: IdParams }>("/links/:id", write, async (req, reply) => {
    await deleteLink(ctx, req.auth, req.params.id);
    return reply.code(204).send();
  });

  app.get<{ Params: IdParams }>("/links/:id/qr", read, async (req, reply) => {
    const { format, size } = qrQuery.parse(req.query);
    const link = await getLinkRow(ctx, req.auth, req.params.id);
    const text = shortUrl(ctx, link.host, link.slug);
    const opts = { errorCorrectionLevel: "M", margin: 2, width: size } as const;
    reply.header("cache-control", "private, max-age=3600").header("etag", `"${link.id}-${link.updatedAt.getTime()}-${format}-${size}"`);
    if (format === "svg") {
      const svg = await QRCode.toString(text, { ...opts, type: "svg" });
      return reply.type("image/svg+xml; charset=utf-8").send(svg);
    }
    const png = await QRCode.toBuffer(text, { ...opts, type: "png" });
    return reply.type("image/png").send(png);
  });
}
