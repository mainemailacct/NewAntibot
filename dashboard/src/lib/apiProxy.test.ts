// @vitest-environment node
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { apiBase, forwardHeaders, proxyToApi, responseHeaders, upstreamUrl } from "./apiProxy";

let server: ReturnType<typeof createServer>;
let base = "";
const seen: { method?: string; url?: string; cookie?: string; body: string }[] = [];

beforeAll(async () => {
  server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      seen.push({ method: req.method, url: req.url, cookie: req.headers.cookie, body: Buffer.concat(chunks).toString() });
      if (req.url?.startsWith("/v1/login")) {
        res.writeHead(200, { "content-type": "application/json", "set-cookie": ["a=1; Path=/", "b=2; Path=/"] });
        res.end('{"ok":true}');
      } else if (req.url?.startsWith("/v1/redir")) {
        res.writeHead(302, { location: "/elsewhere" });
        res.end();
      } else {
        res.writeHead(204);
        res.end();
      }
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(() => server.close());

describe("api proxy", () => {
  it("maps URLs and falls back to localhost", () => {
    expect(apiBase(undefined)).toBe("http://localhost:4000");
    expect(apiBase("http://api:4000//")).toBe("http://api:4000");
    expect(upstreamUrl("http://api:4000/", new URL("http://d/api/links/abc?x=1&y=2"))).toBe("http://api:4000/v1/links/abc?x=1&y=2");
  });
  it("strips hop-by-hop request headers", () => {
    const h = forwardHeaders(new Headers({ host: "d", connection: "keep-alive", cookie: "s=1", "content-type": "application/json" }));
    expect(h.get("host")).toBeNull();
    expect(h.get("connection")).toBeNull();
    expect(h.get("cookie")).toBe("s=1");
  });
  it("keeps every Set-Cookie and drops wire-encoding headers", () => {
    const src = new Headers({ "content-encoding": "gzip", "content-length": "9", "x-a": "1" });
    src.append("set-cookie", "a=1");
    src.append("set-cookie", "b=2");
    const out = responseHeaders(src);
    expect(out.getSetCookie()).toEqual(["a=1", "b=2"]);
    expect(out.get("content-encoding")).toBeNull();
    expect(out.get("x-a")).toBe("1");
  });
  it("proxies to the URL given at call time (runtime, not build time)", async () => {
    const res = await proxyToApi(
      new Request("http://dash/api/login?next=1", { method: "POST", headers: { cookie: "s=1", "content-type": "application/json" }, body: '{"u":1}' }),
      base,
    );
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true });
    expect(res.headers.getSetCookie()).toHaveLength(2);
    expect(seen.at(-1)).toMatchObject({ method: "POST", url: "/v1/login?next=1", cookie: "s=1", body: '{"u":1}' });
  });
  it("does not follow redirects and passes 204 through", async () => {
    const r = await proxyToApi(new Request("http://dash/api/redir"), base);
    expect(r.status).toBe(302);
    expect(r.headers.get("location")).toBe("/elsewhere");
    const n = await proxyToApi(new Request("http://dash/api/other", { method: "DELETE" }), base);
    expect(n.status).toBe(204);
  });
  it("returns 502 when the API is unreachable", async () => {
    const res = await proxyToApi(new Request("http://dash/api/x"), "http://127.0.0.1:1");
    expect(res.status).toBe(502);
    expect((await res.json()).error.code).toBe("upstream_unavailable");
  });
});
