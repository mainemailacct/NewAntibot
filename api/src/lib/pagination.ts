import { z } from "zod";
import { badRequest } from "./errors.js";
import { isUuid } from "./uuid.js";

/** Standard `?limit=&cursor=` query. */
export const pageQuery = z.object({
  limit: z.coerce.number().int().min(1).max(200).default(50),
  cursor: z.string().max(200).optional(),
});

export const encodeCursor = (id: string): string => Buffer.from(id, "utf8").toString("base64url");

/** Decode an opaque cursor (a base64url UUIDv7 id); throws 400 when malformed. */
export function decodeCursor(cursor: string | undefined): string | undefined {
  if (cursor === undefined || cursor === "") return undefined;
  const id = Buffer.from(cursor, "base64url").toString("utf8");
  if (!isUuid(id)) throw badRequest("Invalid cursor", "invalid_cursor");
  return id;
}

/** Trim `limit + 1` fetched rows to a page; ids are UUIDv7 so id order == creation order. */
export function toPage<T extends { id: string }, U>(
  rows: T[],
  limit: number,
  map: (r: T) => U,
): { items: U[]; nextCursor: string | null } {
  const more = rows.length > limit;
  const slice = more ? rows.slice(0, limit) : rows;
  const last = slice[slice.length - 1];
  return { items: slice.map(map), nextCursor: more && last ? encodeCursor(last.id) : null };
}
