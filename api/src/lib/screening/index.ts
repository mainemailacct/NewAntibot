import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import type { Config } from "../../config.js";
import { unprocessable } from "../errors.js";
import { SafeBrowsingProvider } from "./gsb.js";
import { HostListProvider } from "./hostlist.js";
import type { ScreeningProvider, ScreeningVerdict } from "./types.js";
import { urlhausPath } from "./urlhaus.js";

export type { ScreeningProvider, ScreeningVerdict } from "./types.js";
export { HostListProvider, parseHostList, hostMatches } from "./hostlist.js";
export { SafeBrowsingProvider } from "./gsb.js";
export { refreshUrlhaus, startUrlhausRefresh } from "./urlhaus.js";

/** Runs every provider; the first verdict wins. */
export class Screener {
  constructor(private readonly providers: ScreeningProvider[]) {}

  /** Returns the first verdict for the URL, or null when clean. */
  async check(url: URL): Promise<ScreeningVerdict | null> {
    for (const p of this.providers) {
      const v = await p.check(url);
      if (v) return v;
    }
    return null;
  }

  /** Throws 422 `destination_blocked` when the URL is flagged. */
  async assertClean(url: URL, field = "destinationUrl"): Promise<void> {
    const v = await this.check(url);
    if (v) {
      throw unprocessable("Destination is blocked", "destination_blocked", {
        field,
        provider: v.provider,
        reason: v.reason,
      });
    }
  }
}

const here = dirname(fileURLToPath(import.meta.url));

/** Default screener: local blocklist, URLhaus hostfile (if present), Safe Browsing (if keyed). */
export function createScreener(cfg: Config, onError: (err: unknown) => void = () => {}): Screener {
  const blocklist = cfg.AB_BLOCKLIST_FILE ?? join(here, "..", "..", "..", "data", "blocklist-domains.txt");
  const providers: ScreeningProvider[] = [
    new HostListProvider("local_blocklist", blocklist, "listed in local blocklist"),
    new HostListProvider("urlhaus", urlhausPath(cfg.AB_DATA_DIR), "listed in URLhaus"),
  ];
  if (cfg.AB_GSB_API_KEY) providers.push(new SafeBrowsingProvider(cfg.AB_GSB_API_KEY, fetch, onError));
  return new Screener(providers);
}
