# tcpfp - passive TCP/IP SYN fingerprinting

`ParseSYN(raw)` parses an IPv4/IPv6 + TCP header of a client SYN (IPv6 extension headers skipped;
fragments, non-SYN and malformed input are rejected with an error, never a panic).
`Signature(s)` renders our compact signature, `GuessOS(s)` infers the OS family.
`BuildSYN` builds synthetic SYNs for tests.

## Signature format (ours, not p0f's)

    ver:ittl+hops:olen:mss:win,wscale:layout:quirks
    4:64+0:20:1460:mss*44,10:mss,sok,ts,nop,ws:df,id+

`ittl` = observed TTL rounded up to 32/64/128/255, `hops = ittl - TTL`; `olen` = option bytes;
`win` is written `mss*N` when it is a multiple of the MSS; `layout` is the option order
(`mss ws sok ts nop eol`, `?K` unknown kind, `!` truncated). Quirks: `df id+ id- ecn tos flow seq0 ack urg
flags rsv ts0 tsecr pad dup optlen junk nomss mssodd wsbig`.

## Signature table (os.go) and reasoning

The **option order** is the primary key: it is hard-coded in each vendor's TCP stack and survives
version changes, unlike window sizes. Window size and TTL only adjust confidence.

| Family | Layout | Initial TTL | Reasoning |
|---|---|---|---|
| windows | `mss,nop,ws,nop,nop,sok` (no TS) | 128 | Windows Vista-11 stack never sends TCP timestamps by default; windows 8192/64240/65535 |
| windows (old) | `mss,nop,nop,sok` | 128 | XP / window scaling off |
| linux (+Android, ChromeOS) | `mss,sok,ts,nop,ws` | 64 | Linux `tcp_syn_options` order; captured on a 6.x kernel (see testdata/) |
| darwin (macOS, iOS) | `mss,nop,ws,nop,nop,ts,sok,eol` | 64 | XNU order, trailing EOL; window 65535 |
| freebsd | `mss,nop,ws,sok,ts` | 64 | FreeBSD order |
| scanner | no options, or `mss` only with window <= 4096 | often 255 | zmap (no opts, IP ID 54321), masscan (win 1024, mss only, TTL 255), nmap -sS (win 1024-4096, mss only), MSS not first |

Written from first principles / vendor behavior and own captures; p0f.fp is not used or copied.
Limits: hand-built fixtures for non-Linux stacks are representative (see testdata/README.md);
BSD variants other than FreeBSD (OpenBSD etc.) classify as `unknown`.

## Testing

    go test -race ./decision/fingerprint/tcpfp/...
    go test -run '^$' -fuzz FuzzParseSYN -fuzztime 60s ./decision/fingerprint/tcpfp/
