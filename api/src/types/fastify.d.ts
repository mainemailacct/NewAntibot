import type { FastifyReply as Reply, FastifyRequest as Req } from "fastify";
import type { Config } from "../config.js";
import type { Probes } from "../clients/index.js";

export type Role = "owner" | "admin" | "member" | "viewer";

export interface AuthContext {
  userId: string;
  orgId: string;
  role: Role;
}

declare module "fastify" {
  interface FastifyRequest {
    auth: AuthContext;
  }
  interface FastifyInstance {
    config: Config;
    probes: Probes;
    /** preHandler for authenticated routes; replies 401 when not authenticated. */
    authenticate: (request: Req, reply: Reply) => Promise<void>;
  }
}
