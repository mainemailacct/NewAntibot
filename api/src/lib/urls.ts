import { isIP } from "node:net";
import { isNonPublicIp } from "./ip.js";
import { unprocessable } from "./errors.js";

export interface UrlPolicy {
  /** Allow localhost / private IPs / .local / .internal (dev only). */
  allowPrivate: boolean;
}

/**
 * Parse and validate a user-supplied destination URL.
 * Only http/https, no credentials, and (unless allowPrivate) no localhost, private IPs,
 * `.local`, `.internal` or single-label hosts. Throws 422 `destination_rejected`.
 */
export function parseDestination(raw: string, policy: UrlPolicy, field = "destinationUrl"): URL {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw unprocessable("Not a valid URL", "destination_rejected", { field });
  }
  const reject = (reason: string) =>
    unprocessable(`URL rejected: ${reason}`, "destination_rejected", { field, reason });
  if (u.protocol !== "http:" && u.protocol !== "https:") throw reject("only http and https are allowed");
  if (u.username || u.password) throw reject("credentials in URL are not allowed");
  if (!policy.allowPrivate) {
    const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
    if (isIP(host)) {
      if (isNonPublicIp(host)) throw reject("private or reserved IP address");
    } else if (
      host === "localhost" ||
      host.endsWith(".localhost") ||
      host.endsWith(".local") ||
      host.endsWith(".internal") ||
      !host.includes(".")
    ) {
      throw reject("host is not publicly routable");
    } else if (/^[0-9.]+$/.test(host) || /^0x[0-9a-f]+$/i.test(host)) {
      throw reject("numeric host form is not allowed");
    }
  }
  return u;
}
