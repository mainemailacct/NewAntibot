# tcpfp test data

## captured/ (real packets)

`captured/linux-docker-v4.hex` and `captured/linux-docker-v6.hex` are real SYNs
captured with `tcpdump -n -x` inside an `alpine:3.20` container (`ab-t006-srv`) while a second
`alpine:3.20` container (`ab-t006-cli`) ran `curl -4` / `curl -g http://[fd00:6006::2]:8080/` over
a dedicated user-defined Docker bridge network (IPv4 172.29.60.0/24, IPv6 fd00:6006::/64). The kernel is
the Docker Desktop (WSL2) Linux 6.x kernel. Capture command on the server side:

    tcpdump -i eth0 -n -x -l -c 2 "tcp dst port 8080 and (ip6 or tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn)"

Files hold the hex bytes of the IP header + TCP header (no Ethernet header); whitespace is ignored.
Observed: IPv4 `win 64240, mss 1460, sackOK, TS, nop, wscale 10, DF, TTL 64`; IPv6 `win 64800, mss 1440, ...`.

## Hand-built stacks (see `fixtures_test.go`)

Windows 10/11, Windows 7, Linux 5.x, Android, macOS, iOS, FreeBSD, masscan, zmap and nmap are
constructed with `tcpfp.BuildSYN` from the publicly documented characteristics of each stack
(option order, window, window-scale, TTL, IP ID behavior). They were NOT captured from real
devices (none available), so exact windows/scales are representative, not authoritative. The
signature table in `os.go` keys mainly on the option *order*, which is stable across versions.
