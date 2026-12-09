# testing/load

Load tooling for the HTTP/3 throughput measurement (architecture 18.6, M4 fix-list 9). T-063a builds the tools;
T-063b runs the measurement, alone on the machine.

## h3load

HTTP/3 load generator on the quic-go `http3` client. Each `-c` connection has its own UDP socket and QUIC
transport; each runs `-s` request loops back to back. Redirects are never followed (a 3xx is a response).

    go run ./testing/load/h3load -url https://localhost:8443/<slug> -c 8 -s 4 -d 30s -warmup 5s -ca edge-cert.pem -json

Flags: `-url`, `-c`, `-s`, `-d`, `-warmup`, `-ca <pem>` (or `-insecure`), `-addr host:port` (dial override; the URL
host stays the SNI, like `curl --resolve`), `-method`, `-json`. Output: requests, req/s, latency p50/p90/p99/max,
status histogram, errors by kind (`dial/handshake`, `stream`, `timeout`). Test: `go test ./testing/load/...`
(in-process HTTP/3 server, no network).

Note: the loopback/NAT UDP path of Docker Desktop is part of what is measured; compare capture on vs off and h3 vs
h2 on the same path, not absolute numbers.

Clock resolution: Go's monotonic clock on Windows ticks in about 0.5-1 ms steps, so latencies run from the Windows
host are quantised (sub-millisecond requests read 0). For percentiles run h3load in a Linux container on the same
path as k6 (e.g. `docker run --rm -v "$PWD:/src" -w /src golang:1.26 go run ./testing/load/h3load -addr
host.docker.internal:8443 ...`), or state the resolution next to the numbers.

## A/B: QUIC capture on vs off (T-063b)

Same `-c`, `-s`, `-d`, `-warmup` and URL in both arms; the edge is recreated between them so the setting applies and
state is fresh (compose `up -d --force-recreate edge`).

1. `AB_QUIC_CAPTURE=1` (default): recreate the edge, wait healthy, run h3load (repeat 3x, keep the median run).
2. `AB_QUIC_CAPTURE=0`: recreate the edge, check the startup log says capture is off, run the same h3load 3x.
3. Report req/s and p50/p99 for both, plus `ab_edge_decision_seconds` before/after each run. Restore the default.

Run on a quiet machine and record CPU before each block, as in `docs/reports/final/T-042c.md`.

## HTTP/2 comparison (k6 in Docker, same concurrency)

Concurrency for h3load is `-c` x `-s` streams; use the same number as k6 VUs (for example `-c 8 -s 8` = 64 VUs).
Same URL path, the same duration, against the TCP port of the same edge:

    docker run --rm -i -e TARGET=https://host.docker.internal:8443/<slug> grafana/k6 run --insecure-skip-tls-verify \
      --vus 64 --duration 60s - < h2.js

where `h2.js` is a request-phase script T-063b writes in its scratch directory (as for T-042c: a loop of `http.get(__ENV.TARGET, {redirects: 0})` with
the same User-Agent header as h3load sends). k6 runs in Docker behind NAT on the same host, as in T-042c; report its
req/s and `http_req_duration` p50/p99 next to h3load's.
