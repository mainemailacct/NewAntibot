package server

import (
	"net/http"
	"time"

	"antibot/decision/engine"
)

const tarpitPage = "<!doctype html><html><head><meta charset=\"utf-8\"><title>Loading</title></head><body><p>Loading, please wait...</p>"

// doTarpit drips a neutral page one byte per interval for up to MaxDuration.
// When AB_TARPIT_MAX connections are already held, the request gets the decoy.
func (h *Handler) doTarpit(t *hit) {
	n := h.tarpitActive.Add(1)
	if n > int64(h.cfg.TarpitMax) {
		h.tarpitActive.Add(-1)
		h.decoy(t, string(engine.ActionBlock))
		return
	}
	h.metrics.tarpitActive.Inc()
	defer func() {
		h.tarpitActive.Add(-1)
		h.metrics.tarpitActive.Dec()
	}()

	hd := t.w.Header()
	hd.Set("Content-Type", "text/html; charset=utf-8")
	hd.Set("Cache-Control", "no-store")
	h.setDeviceCookie(t.w, t.devID)
	h.setDebug(t)
	t.w.WriteHeader(http.StatusOK)
	h.finish(t, string(engine.ActionBlock), "tarpit", "")
	if t.r.Method == http.MethodHead {
		return
	}
	rcl := http.NewResponseController(t.w)
	_ = rcl.Flush()

	tick := time.NewTicker(h.tarpit.Interval)
	defer tick.Stop()
	deadline := time.NewTimer(h.tarpit.MaxDuration)
	defer deadline.Stop()
	one := []byte{0}
	for i := 0; ; i++ {
		select {
		case <-t.r.Context().Done():
			return
		case <-h.stop:
			return
		case <-deadline.C:
			return
		case <-tick.C:
		}
		if i < len(tarpitPage) {
			one[0] = tarpitPage[i]
		} else {
			one[0] = ' '
		}
		if _, err := t.w.Write(one); err != nil {
			return
		}
		if err := rcl.Flush(); err != nil {
			return
		}
	}
}
