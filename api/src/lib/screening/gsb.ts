import type { ScreeningProvider, ScreeningVerdict } from "./types.js";

/** Google Safe Browsing v4 Lookup (threatMatches:find). Fails open (returns null) on network errors. */
export class SafeBrowsingProvider implements ScreeningProvider {
  readonly name = "google_safe_browsing";

  constructor(
    private readonly apiKey: string,
    private readonly fetchFn: typeof fetch = fetch,
    private readonly onError: (err: unknown) => void = () => {},
    private readonly endpoint = "https://safebrowsing.googleapis.com/v4/threatMatches:find",
  ) {}

  async check(url: URL): Promise<ScreeningVerdict | null> {
    try {
      const res = await this.fetchFn(`${this.endpoint}?key=${encodeURIComponent(this.apiKey)}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        signal: AbortSignal.timeout(3000),
        body: JSON.stringify({
          client: { clientId: "antibot", clientVersion: "1.0.0" },
          threatInfo: {
            threatTypes: ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            platformTypes: ["ANY_PLATFORM"],
            threatEntryTypes: ["URL"],
            threatEntries: [{ url: url.toString() }],
          },
        }),
      });
      if (!res.ok) throw new Error(`safe browsing HTTP ${res.status}`);
      const body = (await res.json()) as { matches?: { threatType?: string }[] };
      const m = body.matches?.[0];
      return m ? { provider: this.name, reason: (m.threatType ?? "THREAT").toLowerCase() } : null;
    } catch (err) {
      this.onError(err);
      return null;
    }
  }
}
