import type { NextConfig } from "next";
import pkg from "./package.json" with { type: "json" };
import { staticSecurityHeaders } from "./src/lib/csp";

const config: NextConfig = {
  output: "standalone",
  reactStrictMode: true,
  poweredByHeader: false,
  env: {
    NEXT_PUBLIC_APP_VERSION: pkg.version,
  },
  // /api/* is proxied at runtime by src/app/api/[...path]/route.ts (AB_API_URL is read per request, not at build time).
  async headers() {
    return [{ source: "/:path*", headers: staticSecurityHeaders }];
  },
};

export default config;
