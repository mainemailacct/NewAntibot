# capture/syn - client SYN capture for TCP fingerprinting

Implements `SYNSource` (`Lookup(remote netip.AddrPort) (*signal.TCPInfo, bool)`, architecture section 8).

* **Linux**: an `AF_PACKET`/`SOCK_DGRAM` raw socket (pure Go via `golang.org/x/sys/unix`, no cgo) with a
  classic BPF filter (`BuildFilter`) that accepts only TCP SYN-without-ACK to the configured port
  (IPv4 non-fragmented; IPv6 without extension headers). Captured IP+TCP headers are kept in a bounded
  ring (default 32768 entries, about 5 MB, oldest evicted first) keyed by (srcIP, srcPort) with a 10 s TTL.
  `Trusted=false` when the source is inside `AB_TCP_FP_UNTRUSTED_CIDRS`.
  **Requires `CAP_NET_RAW`** (run as root or `setcap cap_net_raw+ep`; Docker: `--cap-add NET_RAW`) and the
  container must see client traffic directly (`network_mode: host` or a host-network deployment).
* **Other OS**: a stub; `Lookup` always returns `(nil, false)` and a one-time warning is logged.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `AB_TCP_FP_ENABLED` | `0` | `1` to enable capture |
| `AB_TCP_FP_IFACE` | all | interface name, e.g. `eth0` |
| `AB_TCP_FP_PORT` | `8443` | destination TCP port (the edge HTTPS port) |
| `AB_TCP_FP_UNTRUSTED_CIDRS` | empty | comma-separated client ranges known to be NATed/proxied |

`ConfigFromEnv(os.Getenv)` builds a `Config`; `New(cfg)` starts the capture, `Close()` stops it.

## Local Docker Desktop

The SYN a container sees comes from Docker's NAT/userland proxy, not from the real client, so it would
fingerprint Docker instead of the visitor. Keep `AB_TCP_FP_ENABLED=0` locally. The feature is meant
for Linux edge hosts that receive direct client traffic.

## Testing

    go test -race ./edge/internal/capture/syn/...        # portable (filter run in the x/net/bpf VM)
    docker run --rm --cap-add NET_RAW -v "$PWD":/src -w /src golang:1.26 \
      go test -tags integration ./edge/internal/capture/syn/...
