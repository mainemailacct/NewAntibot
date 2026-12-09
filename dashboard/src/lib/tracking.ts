import { DEFAULT_CLICK_ID_PARAM } from "./linkForm";

/** Origin that serves `/__ab/b.js`: the edge host of the link's short URL (a placeholder when unknown). */
export function edgeOrigin(shortUrl: string | undefined): string {
  if (!shortUrl) return "https://YOUR-EDGE-HOST";
  try {
    return new URL(shortUrl).origin;
  } catch {
    return "https://YOUR-EDGE-HOST";
  }
}

/** The landing-page snippet of architecture 16.6 (`data-param` = the click id parameter name). */
export function beaconSnippet(origin: string, param: string): string {
  const p = param.trim() || DEFAULT_CLICK_ID_PARAM;
  return `<script src="${origin}/__ab/b.js" async data-param="${p}"></script>`;
}

/** CSP additions the operator must allow on the landing page: the script is loaded from the edge and the beacon is posted to it. */
export function beaconCsp(origin: string): string {
  return `script-src ${origin}; connect-src ${origin}`;
}

export const BEACON_PRIVACY =
  "The beacon records aggregate pointer, key and scroll statistics for up to 30 seconds. No raw coordinates, key values, cookies or page text are collected. It is sent once, with no cookies. Mention it in your privacy notice.";
