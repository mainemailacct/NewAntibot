/** Result of screening one URL. */
export interface ScreeningVerdict {
  provider: string;
  reason: string;
}

/** A pluggable destination-screening provider. Return null when the URL is not flagged. */
export interface ScreeningProvider {
  readonly name: string;
  check(url: URL): Promise<ScreeningVerdict | null>;
}
