import { randomBytes } from "node:crypto";
import type { Redis } from "ioredis";
import type { Role } from "../types/fastify.js";

export const SESSION_TTL_SECONDS = 7 * 24 * 3600;
export const SESSION_COOKIE = "ab_session";
const key = (id: string) => `ab:sess:${id}`;

export interface SessionData {
  userId: string;
  orgId: string;
  role: Role;
}

/** Create a session in Redis and return its opaque id. */
export async function createSession(redis: Redis, data: SessionData): Promise<string> {
  const id = randomBytes(32).toString("base64url");
  await redis.set(key(id), JSON.stringify(data), "EX", SESSION_TTL_SECONDS);
  return id;
}

/** Load a session and slide its TTL. Returns null when missing/expired/corrupt. */
export async function loadSession(redis: Redis, id: string): Promise<SessionData | null> {
  if (!/^[A-Za-z0-9_-]{20,64}$/.test(id)) return null;
  const raw = await redis.get(key(id));
  if (!raw) return null;
  try {
    const d = JSON.parse(raw) as SessionData;
    if (typeof d.userId !== "string" || typeof d.orgId !== "string") return null;
    await redis.expire(key(id), SESSION_TTL_SECONDS);
    return d;
  } catch {
    return null;
  }
}

/** Delete a session. */
export async function destroySession(redis: Redis, id: string): Promise<void> {
  await redis.del(key(id));
}
