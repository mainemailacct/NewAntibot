package server

import (
	"context"
	"time"

	"antibot/decision/engine"
	"antibot/decision/signal"
)

// NavRecorder persists the navigation state read by the l8nav collector
// (*l8nav.Recorder implements it). The default is a no-op. Calls happen on a
// background worker with a short timeout and may be dropped under load.
type NavRecorder interface {
	Record(ctx context.Context, orgID, linkKey, rid, deviceID, ipHash string, ts time.Time) error
	Record404(ctx context.Context, ipHash string) error
}

type noopNavRecorder struct{}

func (noopNavRecorder) Record(context.Context, string, string, string, string, string, time.Time) error {
	return nil
}
func (noopNavRecorder) Record404(context.Context, string) error { return nil }

// recordNav records one request-phase link request after its decision (async,
// never on the request path). Whitelisted and verified-agent requests are not
// recorded: they must never build enumeration evidence against themselves.
func (h *Handler) recordNav(t *hit) {
	if t.dec == nil || t.dec.Action == engine.ActionWhitelist || t.dec.Category == signal.CatVerifiedAgent {
		return
	}
	rc, l := t.rc, t.res.Link
	org, key, rid, dev, iph, ts := l.OrgID, l.ID, rc.RequestID, t.devID, rc.IPHash, rc.ReceivedAt
	h.async(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := h.nav.Record(ctx, org, key, rid, dev, iph, ts); err != nil {
			h.log.Warn("nav record failed", "err", err.Error())
		}
	})
}

// recordNotFound records a not-found probe: one 404 count for the client IP
// and the requested path as a link key of the IP's (and the device's, when it
// already has a valid cookie) navigation history.
func (h *Handler) recordNotFound(t *hit) {
	rc := t.rc
	dev := ""
	if v, ok := rc.Cookies[deviceCookie]; ok && h.sig.validDeviceID(v) {
		dev = v
	}
	path, rid, iph, ts := rc.Path, rc.RequestID, rc.IPHash, rc.ReceivedAt
	h.async(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := h.nav.Record(ctx, "", path, rid, dev, iph, ts); err != nil {
			h.log.Warn("nav record failed", "err", err.Error())
		}
		if err := h.nav.Record404(ctx, iph); err != nil {
			h.log.Warn("nav record404 failed", "err", err.Error())
		}
	})
}
