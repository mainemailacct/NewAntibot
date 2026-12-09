// Node HTTP client driver. Usage: node node-client.mjs <fetch|axios> <url> <headers-json>
// Prints one JSON line. TLS verification off (dev certs); redirects not followed.
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
const [lib, url, headersJson] = process.argv.slice(2);
const headers = JSON.parse(headersJson ?? "{}");
const hasHeaders = Object.keys(headers).length > 0;
try {
  let status, location, debug, body;
  if (lib === "fetch") {
    const r = await fetch(url, { redirect: "manual", headers: hasHeaders ? headers : undefined, signal: AbortSignal.timeout(15000) });
    status = r.status;
    location = r.headers.get("location") ?? undefined;
    debug = r.headers.get("x-ab-debug") ?? undefined;
    body = await r.text();
  } else if (lib === "axios") {
    const axios = (await import("axios")).default;
    const r = await axios.get(url, {
      maxRedirects: 0,
      validateStatus: () => true,
      headers: hasHeaders ? headers : undefined,
      responseType: "text",
      transformResponse: (d) => d,
      timeout: 15000,
    });
    status = r.status;
    location = r.headers["location"];
    debug = r.headers["x-ab-debug"];
    body = String(r.data ?? "");
  } else throw new Error("unknown lib " + lib);
  console.log(JSON.stringify({ status, location, debug, bodyHead: (body ?? "").slice(0, 2048) }));
} catch (e) {
  console.log(JSON.stringify({ error: String(e?.cause?.code ?? e?.message ?? e).slice(0, 300) }));
}
