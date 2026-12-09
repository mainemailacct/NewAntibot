import type { NextRequest } from "next/server";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

/**
 * Streaming proxy for the SSE endpoint. Next rewrites can buffer long-lived
 * responses, so this Route Handler pipes the upstream body through unchanged.
 */
export async function GET(req: NextRequest): Promise<Response> {
  const base = (process.env.AB_API_URL ?? "http://localhost:4000").replace(/\/+$/, "");
  const headers: Record<string, string> = { accept: "text/event-stream" };
  const cookie = req.headers.get("cookie");
  if (cookie) headers.cookie = cookie;
  const last = req.headers.get("last-event-id");
  if (last) headers["last-event-id"] = last;

  let upstream: Response;
  try {
    upstream = await fetch(`${base}/v1/stream/decisions`, { headers, signal: req.signal, cache: "no-store" });
  } catch {
    return Response.json({ error: { code: "upstream_unavailable", message: "API unreachable", details: {} } }, { status: 502 });
  }
  if (!upstream.ok || !upstream.body) {
    return new Response(upstream.body, { status: upstream.status, headers: { "content-type": upstream.headers.get("content-type") ?? "application/json" } });
  }
  return new Response(upstream.body, {
    status: 200,
    headers: {
      "content-type": "text/event-stream; charset=utf-8",
      "cache-control": "no-cache, no-transform",
      connection: "keep-alive",
      "x-accel-buffering": "no",
    },
  });
}
