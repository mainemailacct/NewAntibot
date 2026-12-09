import type { NextRequest } from "next/server";
import { proxyToApi } from "@/lib/apiProxy";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

/**
 * `/api/*` -> `${AB_API_URL}/v1/*`, resolved from the environment on every request so one dashboard image works in any
 * deployment (it replaces a build-time Next rewrite). `/api/stream/decisions` has its own, more specific handler.
 */
async function handle(req: NextRequest): Promise<Response> {
  return proxyToApi(req, process.env.AB_API_URL);
}

export const GET = handle;
export const POST = handle;
export const PUT = handle;
export const PATCH = handle;
export const DELETE = handle;
export const HEAD = handle;
export const OPTIONS = handle;
