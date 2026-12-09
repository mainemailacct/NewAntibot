import { mkdir, rename, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";

export const URLHAUS_HOSTFILE_URL = "https://urlhaus.abuse.ch/downloads/hostfile/";

/** Path of the URLhaus hostfile inside the data dir. */
export const urlhausPath = (dataDir: string): string => join(dataDir, "feeds", "urlhaus-hosts.txt");

/** Download the URLhaus hostfile to AB_DATA_DIR/feeds (atomic replace). */
export async function refreshUrlhaus(dataDir: string, fetchFn: typeof fetch = fetch): Promise<void> {
  const res = await fetchFn(URLHAUS_HOSTFILE_URL, { signal: AbortSignal.timeout(60_000) });
  if (!res.ok) throw new Error(`urlhaus HTTP ${res.status}`);
  const target = urlhausPath(dataDir);
  await mkdir(dirname(target), { recursive: true });
  const tmp = `${target}.tmp`;
  await writeFile(tmp, await res.text());
  await rename(tmp, target);
}

/** Refresh now (if missing/old is the caller's call) and then daily. Returns a stop function. */
export function startUrlhausRefresh(
  dataDir: string,
  onError: (err: unknown) => void,
  fetchFn: typeof fetch = fetch,
): () => void {
  const run = () => refreshUrlhaus(dataDir, fetchFn).catch(onError);
  void run();
  const t = setInterval(run, 24 * 3600 * 1000);
  t.unref();
  return () => clearInterval(t);
}
