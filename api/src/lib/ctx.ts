import type { Redis } from "ioredis";
import type { Config } from "../config.js";
import type { Db } from "../db/index.js";
import type { Screener } from "./screening/index.js";

/** Resolves TXT records for a name (each record's chunks joined). */
export type TxtResolver = (name: string) => Promise<string[]>;

/** Dependencies shared by the service layer (routes, seed, resync). */
export interface Ctx {
  config: Config;
  db: Db;
  redis: Redis;
  screener: Screener;
  txtResolver: TxtResolver;
}

/** Authenticated actor for audit + authorization. */
export interface Actor {
  userId: string;
  orgId: string;
  role: "owner" | "admin" | "member" | "viewer";
}
