import fp from "fastify-plugin";
import { allowedOrigins } from "../config.js";
import { ApiError } from "../lib/errors.js";
import { SESSION_COOKIE } from "../lib/sessions.js";

const MUTATING = new Set(["POST", "PUT", "PATCH", "DELETE"]);
/** Public, cookie-less endpoints that legitimately receive cross-origin posts. */
const ORIGIN_EXEMPT = new Set(["/v1/abuse/reports"]);

/**
 * CSRF / content-type guard for state-changing requests:
 *  - a body must be `application/json` (415 otherwise);
 *  - an `Origin` header, when present, must be allowed (403 `bad_origin`);
 *  - a request carrying the session cookie without `Origin` is refused (403 `origin_required`).
 * Also accepts empty JSON bodies (e.g. logout) instead of failing with 400.
 */
export default fp(
  async (app) => {
    const origins = allowedOrigins(app.config);

    app.removeContentTypeParser("application/json");
    app.addContentTypeParser("application/json", { parseAs: "string" }, (_req, body, done) => {
      if (body === "") return done(null, undefined);
      try {
        done(null, JSON.parse(body as string));
      } catch {
        done(new ApiError(400, "bad_request", "Malformed JSON body"), undefined);
      }
    });

    app.addHook("onRequest", async (request) => {
      if (!MUTATING.has(request.method)) return;
      const path = request.url.split("?")[0] ?? "";
      const len = Number(request.headers["content-length"] ?? 0);
      const hasBody = len > 0 || request.headers["transfer-encoding"] !== undefined;
      const ct = (request.headers["content-type"] ?? "").toLowerCase();
      if (hasBody && !ct.startsWith("application/json")) {
        throw new ApiError(415, "unsupported_media_type", "Content-Type must be application/json");
      }
      if (ORIGIN_EXEMPT.has(path)) return;
      const origin = request.headers.origin;
      if (origin !== undefined) {
        if (!origins.has(origin.replace(/\/$/, ""))) {
          throw new ApiError(403, "bad_origin", "Origin not allowed");
        }
      } else if (request.cookies?.[SESSION_COOKIE]) {
        throw new ApiError(403, "origin_required", "Origin header required");
      }
    });
  },
  { name: "auth-guard", dependencies: ["@fastify/cookie"] },
);
