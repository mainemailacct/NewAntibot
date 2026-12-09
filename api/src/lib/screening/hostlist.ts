import { readFile, stat } from "node:fs/promises";
import type { ScreeningProvider, ScreeningVerdict } from "./types.js";

/** Parse a blocklist: one domain per line, `#` comments; also accepts hosts-file lines (`0.0.0.0 domain`). */
export function parseHostList(text: string): Set<string> {
  const out = new Set<string>();
  for (const line of text.split(/\r?\n/)) {
    const t = line.replace(/#.*$/, "").trim().toLowerCase();
    if (!t) continue;
    const parts = t.split(/\s+/);
    const host = parts.length > 1 && /^[0-9.:]+$/.test(parts[0] ?? "") ? parts[1] : parts[0];
    if (host) out.add(host.replace(/^\*\./, "").replace(/\.$/, ""));
  }
  return out;
}

/** True when host or any parent domain is in the set. */
export function hostMatches(set: ReadonlySet<string>, host: string): boolean {
  let h = host.toLowerCase().replace(/\.$/, "");
  for (;;) {
    if (set.has(h)) return true;
    const i = h.indexOf(".");
    if (i < 0) return false;
    h = h.slice(i + 1);
  }
}

/** File-backed host list provider; reloads when the file's mtime changes. Missing file = empty list. */
export class HostListProvider implements ScreeningProvider {
  private set: Set<string> = new Set();
  private mtime = -1;

  constructor(
    readonly name: string,
    private readonly path: string,
    private readonly reason: string,
  ) {}

  private async load(): Promise<void> {
    try {
      const st = await stat(this.path);
      if (st.mtimeMs === this.mtime) return;
      this.set = parseHostList(await readFile(this.path, "utf8"));
      this.mtime = st.mtimeMs;
    } catch {
      this.set = new Set();
      this.mtime = -1;
    }
  }

  async check(url: URL): Promise<ScreeningVerdict | null> {
    await this.load();
    return hostMatches(this.set, url.hostname) ? { provider: this.name, reason: this.reason } : null;
  }
}
