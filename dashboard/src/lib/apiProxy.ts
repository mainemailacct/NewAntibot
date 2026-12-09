/** Runtime proxy from the dashboard's `/api/*` to the API's `/v1/*` (M4 fix 3). */

const HOP_BY_HOP = new Set([
  "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade", "host",
]);
/** Response headers that describe the upstream wire encoding; fetch has already decoded the body. */
const WIRE = new Set(["content-encoding", "content-length"]);

export function apiBase(env: string | undefined): string {
  return (env && env.trim() !== "" ? env : "http://localhost:4000").replace(/\/+$/, "");
}

/** Maps a dashboard URL (`/api/links?x=1`) to the upstream URL (`${base}/v1/links?x=1`). */
export function upstreamUrl(base: string, url: URL): string {
  return `${apiBase(base)}/v1${url.pathname.replace(/^\/api/, "")}${url.search}`;
}

export function forwardHeaders(src: Headers): Headers {
  const out = new Headers();
  src.forEach((v, k) => {
    if (!HOP_BY_HOP.has(k.toLowerCase())) out.set(k, v);
  });
  out.set("accept-encoding", "identity");
  return out;
}

export function responseHeaders(src: Headers): Headers {
  const out = new Headers();
  src.forEach((v, k) => {
    const l = k.toLowerCase();
    if (!HOP_BY_HOP.has(l) && !WIRE.has(l) && l !== "set-cookie") out.append(k, v);
  });
  for (const c of src.getSetCookie()) out.append("set-cookie", c);
  return out;
}

export async function proxyToApi(req: Request, apiUrl: string | undefined): Promise<Response> {
  const url = new URL(req.url);
  const hasBody = req.method !== "GET" && req.method !== "HEAD" && req.body !== null;
  const init: RequestInit & { duplex?: "half" } = {
    method: req.method,
    headers: forwardHeaders(req.headers),
    redirect: "manual",
    cache: "no-store",
    signal: req.signal,
  };
  if (hasBody) {
    init.body = req.body;
    init.duplex = "half";
  }
  let upstream: Response;
  try {
    upstream = await fetch(upstreamUrl(apiBase(apiUrl), url), init);
  } catch {
    return Response.json({ error: { code: "upstream_unavailable", message: "API unreachable", details: {} } }, { status: 502 });
  }
  return new Response(upstream.status === 204 || upstream.status === 304 ? null : upstream.body, {
    status: upstream.status,
    statusText: upstream.statusText,
    headers: responseHeaders(upstream.headers),
  });
}
