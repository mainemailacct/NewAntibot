// T-063b: HTTP/2 request-phase load for the A/B against h3load. Usage:
//   docker run --rm -i -e TARGET=https://host.docker.internal:8443/<slug> -e UA=<same UA as h3load> grafana/k6 run \
//     --insecure-skip-tls-verify --vus 32 --duration 30s - < testing/load/h2.js
/* global __ENV */ // k6 runtime global
import http from "k6/http";
export default function () {
  http.get(__ENV.TARGET, { redirects: 0, headers: { "User-Agent": __ENV.UA || "h3load/1" } });
}
