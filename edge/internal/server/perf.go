package server

import "antibot/decision/signal"

// knownProbes bounds the metric label set: client-supplied probe names outside this list are ignored.
var knownProbes = map[string]struct{}{
	"rtt": {}, "webrtc": {}, "webgpu": {}, "audio": {}, "hw": {}, "headless": {}, "wasm": {}, "webdriver": {}, "autoGlobals": {},
	"cdp": {}, "nativeTamper": {}, "screen": {}, "mq": {}, "l5basic": {}, "webgl": {}, "canvas": {}, "fonts": {}, "iframe": {},
}

// observePerf records the optional client timing telemetry (never used for scoring).
func (h *Handler) observePerf(p *signal.SensorPerf) {
	if p == nil {
		return
	}
	if p.Boot > 0 {
		h.metrics.sensorPerf.WithLabelValues("boot").Observe(p.Boot)
	}
	if p.Enc > 0 {
		h.metrics.sensorPerf.WithLabelValues("enc").Observe(p.Enc)
	}
	for k, v := range p.Probes {
		if _, ok := knownProbes[k]; ok {
			h.metrics.sensorPerf.WithLabelValues("probe_" + k).Observe(v)
		}
	}
}
