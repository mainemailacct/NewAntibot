/** Content-Security-Policy for dashboard pages (T-055 F-7). A fresh nonce per request; see src/proxy.ts. */
export function buildCsp(nonce: string, dev: boolean): string {
  return [
    "default-src 'self'",
    // 'strict-dynamic': scripts loaded by nonce'd Next bootstrap scripts are trusted; 'self' is ignored by CSP3 browsers then.
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${dev ? " 'unsafe-eval'" : ""}`,
    // React/Tailwind emit style attributes, which a nonce cannot cover.
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: blob:",
    "font-src 'self' data:",
    "connect-src 'self'",
    "object-src 'none'",
    "frame-ancestors 'none'",
    "base-uri 'none'",
    "form-action 'self'",
  ].join("; ");
}

/** Response headers that do not depend on the request (applied to every route by next.config.ts). */
export const staticSecurityHeaders: { key: string; value: string }[] = [
  // Only meaningful over HTTPS (browsers ignore it on http://localhost); the dashboard sits behind a TLS-terminating proxy.
  { key: "Strict-Transport-Security", value: "max-age=31536000; includeSubDomains" },
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "Referrer-Policy", value: "same-origin" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=(), payment=(), usb=()" },
];
