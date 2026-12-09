# signals/l8nav

Navigation collector (architecture 16.4). Request phase, I/O (read-only; the edge writes through `Recorder`).

State: `ab:nav:d:{deviceId}` / `ab:nav:i:{ipHash}` ZSET (score ts ms, member `slugHash:rid`, TTL 10 min, trimmed to 200),
`ab:nav:404:{ipHash}` counter (TTL 10 min). `Recorder.Record(ctx, orgID, linkKey, rid, deviceID, ipHash, ts)` and
`Recorder.Record404(ctx, ipHash)` write them; `SlugHash(orgID, linkKey)` is the member prefix (link id, or the path for not-found).
The current request is added to the history before evaluating.

| Signal | Weight | Device-keyed | IP-keyed |
|---|---|---|---|
| `l8.nav.enumeration` | 2.5 | >= 8 distinct links in 60 s | >= 25 distinct links in 60 s, or >= 5 not-found probes in 10 min |
| `l8.nav.link_burst` | 1.5 | >= 6 distinct links in 10 s | >= 20 in 10 s |
| `l8.nav.uniform_timing` | 1.5 | >= 6 requests, inter-arrival CV < 0.1 and mean >= 20 ms | same |

**Shared IPs.** IP-keyed Score is capped at 0.5 (0.25 for `asnClass` mobile = "halved"); private/CGNAT addresses
(`IsPrivate`) are ignored. With confidence 0.8 the worst IP-only signal is 1.0 point, below the 1.5 guardrail.
`TestCorporateNATGuardrail` covers a 150-person office with perfectly paced arrivals and 40 not-found probes on every
ASN class, plus a realistic NAT (no signal), and `TestNormalUserThreeLinksInAMinute` a normal user.

`l8.nav.funnel_skip` (1.0, beacon phase, no Redis): from the beacon `nav` object, score 0.5 when the landing page lived < 300 ms, 0.8 when it was never visible and lived < 1.5 s (confidence 0.7, so at most 0.56 points; a missing or zero dwell is never evidence).
Deviation: "links of one org" is not separable because members carry only `slugHash` (which already hashes the org);
the burst counts distinct links of the key regardless of org. Test: `go test ./decision/signals/l8nav`.
