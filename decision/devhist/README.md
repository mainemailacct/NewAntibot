# devhist

Redis device history (architecture 15.5). `New(rdb, Config{})`; `Lookup(ctx, dh, iph)` is one pipelined round
trip (HMGET + 2x PFCOUNT + EXISTS); `Observe(ctx, dh, iph, Verdict)` is one pipelined write.
`ObserveRisk` additionally flags on bot verdict with risk >= 90; plain `Observe` flags once the bot count
reaches 3. `Adapter{S: store}` implements the edge `DeviceObserver` (`Observe(ctx, dh, iph, verdict string)`).
`Hash(key, *SensorData)` = `signal.DeviceHash`, or "" unless canvas.h, webgl.renderer and fonts.h are present.

Keys/TTLs: `ab:dh:{dh}` HASH {first,last,n,human,bot} 30 d; `ab:dh:ips:{dh}` HLL 24 h;
`ab:dh:byip:{iph}` HLL 1 h; `ab:dh:flagged:{dh}` 30 d. "Distinct days" is approximated from first/last.

Test: `go test -race -cover ./decision/devhist` (miniredis).
