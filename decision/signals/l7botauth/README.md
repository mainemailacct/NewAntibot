# signals/l7botauth

Web Bot Auth collector (architecture 16.3, 16.9). Request phase, I/O (reads the Redis directory cache; never fetches inline).

| Signal | Weight | Meaning |
|---|---|---|
| `l7.botauth.verified` | VetoAllow, `verified_agent` | valid signature from a host in `AB_BOTAUTH_TRUSTED` (`Config.Trusted`, see `ParseTrusted`); evidence `agent` = host |
| `l7.botauth.declared` | 3.0, `automation_tool` | valid signature from any other host: an honest, self-identified bot |
| `l7.botauth.invalid` | 2.5 | `web-bot-auth` signature present but malformed, stale, uncovered, key not in the directory, or bad signature |

Behaviour: no `Signature-Input`, or one without the `web-bot-auth` tag = nothing. A cache miss or a negative cache entry
= nothing (the request is evaluated unsigned; the directory fetch runs in the background and the next request uses the cache).
Redis errors are collector errors. The agent host comes from `Signature-Agent`; IP literals, ports and userinfo are invalid,
so a hostile header cannot make the proxy fetch internal addresses. Whitelisted IPs are handled by the engine before collectors.
The `agent` attr named in the contract is exposed as signal evidence (collectors must not write `rc.Attrs`).
Tests: `go test -race ./decision/signals/l7botauth` (in-process HTTPS directory).
