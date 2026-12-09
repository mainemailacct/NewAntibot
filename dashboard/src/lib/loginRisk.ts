import { formatCount } from "./format";

/** Plain-language flag definitions (api/README, risk formula). */
export const FLAG_INFO: Record<string, { label: string; help: string }> = {
  stuffing: { label: "Credential stuffing", help: "At least 10 distinct usernames from one address or device, with few successes." },
  spray: { label: "Password spray", help: "One password fingerprint tried against 5 or more usernames within an hour." },
  velocity: { label: "Velocity", help: "Many attempts from one address in a minute, or repeated failures of one username." },
  new_device: { label: "New device", help: "The username has known devices and this one is not among them." },
};

export function flagLabel(flag: string): string {
  return FLAG_INFO[flag]?.label ?? flag.replace(/_/g, " ");
}

/** Share of attempts as text, safe for zero attempts. */
export function rateText(part: number, total: number): string {
  if (total <= 0) return "0%";
  const r = (part / total) * 100;
  return r > 0 && r < 0.1 ? "<0.1%" : `${r.toFixed(r >= 10 ? 0 : 1)}%`;
}

export function countText(n: number): string {
  return formatCount(n);
}

/** `curl` example for POST /v1/risk/login with a placeholder key (never a real key). */
export function loginRiskSnippet(apiBase: string): string {
  return [
    `curl -X POST ${apiBase}/v1/risk/login \\`,
    `  -H "Authorization: Bearer YOUR_API_KEY" \\`,
    `  -H "Content-Type: application/json" \\`,
    `  -d '{`,
    `    "username": "alice@example.com",`,
    `    "ip": "203.0.113.7",`,
    `    "outcome": "failure",`,
    `    "passwordFingerprint": "<keyed hash of the password, never the password>"`,
    `  }'`,
    ``,
    `# -> { "risk": 72, "flags": ["spray"], "action": "challenge", "requestId": "…" }`,
  ].join("\n");
}

export const LOGIN_RISK_NOTES = [
  "Call it before you check the password (outcome attempt) and again with the result (success or failure).",
  "The username is hashed on arrival and never stored in clear. Send an opaque keyed hash of the password as passwordFingerprint, never the password itself.",
  "Act on the action: allow, show your own challenge for challenge, refuse for block.",
  "The API key needs the risk:write scope.",
];
