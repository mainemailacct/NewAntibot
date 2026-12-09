# edge/internal/transport

The edge's HTTPS server layer (architecture §8). It runs its own accept loop so the edge can see what Go's `net/http` hides:

- the **raw TLS ClientHello** (handshake message, reassembled across records/segments, ≤ 64 KB),
- the **HTTP/2 connection frames** the client sent before and including its first `HEADERS` frame,
- request **headers in wire order** (HTTP/1.1 header lines; HTTP/2 via a per-connection HPACK decoder) plus the HTTP/2 **pseudo-header order**.

## Flow

`accept → peek TLS records until ClientHello complete (HandshakeTimeout) → replay into tls.Server → handshake → tap decrypted reads → h2: x/net/http2 ServeConn | h1: net/http over an in-memory listener`.

The tap is a passive parser fed from the same goroutine that reads the connection, so the capture for a request always exists before its handler runs. Captures are matched to requests by `(method, request-target)` FIFO; HTTP/1.1 is strictly sequential (older unclaimed entries are discarded), HTTP/2 entries are removed individually. Matching is done eagerly by a wrapper around your handler and stored in the request context, so `RequestCapture` is idempotent and never blocks.

## Using it

```go
srv := transport.NewServer(transport.ServerConfig{Handler: h, TLSConfig: tlsCfg, SYNSource: syn})
go srv.Serve(ln)            // returns transport.ErrServerClosed after Shutdown
...
srv.Shutdown(ctx)           // drains h1 + h2; force-closes when ctx expires

// in a handler:
ci, _ := transport.FromContext(r.Context())
ci.TLS()                    // *signal.TLSInfo (RawClientHello, SNI, ALPN, version)
hdrs, h2 := ci.RequestCapture(r)   // wire-order []signal.Header (no HTTP/2 pseudo-headers); h2 != nil only for HTTP/2
ci.TCP()                    // *signal.TCPInfo from SYNSource (or SetTCP)
```

Notes and limits:

- Handlers get a wrapped conn, so `net/http` cannot see a `*tls.Conn`. `r.TLS` is filled by the transport, but **use `ConnInfo` as the source of truth**. `r.RemoteAddr` is the socket peer.
- `RequestCapture` is best-effort and returns `(nil, nil)` when nothing matches: connections upgraded away from HTTP/1.1 (`Upgrade`, `CONNECT`) stop being parsed; malformed heads stop capture for the rest of the connection (the real server still handles them).
- `H2Info.Frames` is shared (read-only) by every request on the connection; frame payload copies are capped at 4 KiB, at most 128 frames. `CONTINUATION` frames of the first header block are not included.
- Extra field `ServerConfig.MaxHeaderBytes` (default 64 KiB) bounds head size and capture buffers.
- `Serve` starts one shared HTTP/1.1 goroutine that ends on `Shutdown`; always call `Shutdown`.

## Dev certs and manual check

```bash
bash scripts/dev-certs.sh                       # data/certs/{ca,edge,edge-key}.pem (idempotent)
go run ./edge/internal/transport/example -addr :8443   # then browse https://localhost:8443/
```

## Tests

```bash
go test -race ./edge/internal/transport/...
go test -run xxx -bench . -benchtime 3s ./edge/internal/transport/   # transport vs stdlib, h1 + h2
```

Tests use in-process self-signed certs; they cover ClientHello equality against a recording client conn, multi-record hellos, h1 raw ordering/pipelining/chunked bodies, h2 custom HPACK order + CONTINUATION + dynamic table reuse, concurrent streams, malformed/non-TLS input, timeouts, MaxConns, shutdown, and `goleak`.
