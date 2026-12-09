import { Resolver } from "node:dns/promises";
import type { TxtResolver } from "./ctx.js";

/** TXT resolver using node:dns with a hard timeout; resolves [] when the name has no TXT records. */
export function createTxtResolver(timeoutMs = 3000): TxtResolver {
  return async (name) => {
    const r = new Resolver({ timeout: timeoutMs, tries: 1 });
    try {
      const records = await r.resolveTxt(name);
      return records.map((chunks) => chunks.join(""));
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "ENODATA" || code === "ENOTFOUND" || code === "NXDOMAIN") return [];
      throw err;
    }
  };
}
