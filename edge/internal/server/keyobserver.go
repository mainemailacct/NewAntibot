package server

import (
	"context"
	"strings"
	"time"

	"antibot/decision/signal"
	"antibot/internal/contract"
)

// KeyObserver receives the outcome of every sensor/challenge-phase decision that
// carries a verified device key (key_status = ok). The integration task adapts
// decision/keyhist.Store.Observe to it; the default is a no-op. Calls happen on
// a background worker with a short timeout and may be dropped under load.
// verdict is one of VerdictHuman, VerdictBot, VerdictUnknown.
type KeyObserver interface {
	Observe(ctx context.Context, kid, deviceHash, uaFamily, verdict string) error
}

type noopKeyObserver struct{}

func (noopKeyObserver) Observe(context.Context, string, string, string, string) error { return nil }

// observeKey reports a verified key to the KeyObserver (best effort, async).
func (h *Handler) observeKey(t *hit, verdict string) {
	if t.kid == "" {
		return
	}
	kid, dh, ua := t.kid, t.deviceHash, strings.ToLower(t.rc.Enrich.Device.Browser)
	h.rememberKid(t.devID, kid)
	h.async(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := h.keyObs.Observe(ctx, kid, dh, ua, verdict); err != nil {
			h.log.Warn("key observe failed", "err", err.Error())
		}
	})
}

// applyKey verifies the payload key proof against the sensor ticket id, sets the
// key_status / kid attrs and returns the verified kid ("" unless status ok).
func (h *Handler) applyKey(attrs map[string]string, sd *signal.SensorData, tid string) string {
	if sd == nil {
		return ""
	}
	st := contract.KeyStatus(sd.Key, tid)
	attrs[signal.AttrKeyStatus] = st
	h.metrics.keyStatus.WithLabelValues(st).Inc()
	if st != signal.KeyOK {
		return ""
	}
	attrs[signal.AttrKid] = sd.Key.Kid
	return sd.Key.Kid
}

// validBehavior bounds the L6 aggregate (shape only: values are never trusted, only scored).
func validBehavior(b *signal.Behavior) bool {
	if b == nil {
		return true
	}
	f := func(vs ...float64) bool {
		for _, v := range vs {
			if v < -1e9 || v > 1e9 || v != v {
				return false
			}
		}
		return true
	}
	n := func(vs ...int) bool {
		for _, v := range vs {
			if v < 0 || v > 10_000_000 {
				return false
			}
		}
		return true
	}
	ok := f(b.DurMs)
	if e := b.Events; e != nil {
		ok = ok && n(e.N, e.Trusted, e.Untrusted) && okStrs(e.Types, 16)
		for _, s := range e.Types {
			ok = ok && len(s) <= 32
		}
	}
	if s := b.Seq; s != nil {
		ok = ok && n(s.Violations) && len(s.FirstType) <= 32 && okStr(s.FirstType)
	}
	if p := b.Pointer; p != nil {
		ok = ok && n(p.N, p.Overshoots, p.Teleports) && f(p.PathLen, p.Straightness, p.SpeedCv, p.AccelCv, p.Jerk, p.CurvatureEntropy, p.IdleMs, p.Coalesced)
	}
	if c := b.Clicks; c != nil {
		ok = ok && n(c.N) && len(c.CenterDist) <= 10 && len(c.DwellMs) <= 10 && f(c.CenterDist...) && f(c.DwellMs...)
	}
	if k := b.Keys; k != nil {
		ok = ok && n(k.N, k.Corrections) && f(k.DwellCv, k.FlightCv)
	}
	if s := b.Scroll; s != nil {
		ok = ok && n(s.N) && f(s.DeltaCv)
	}
	if m := b.Motion; m != nil {
		ok = ok && n(m.Samples) && f(m.Noise)
	}
	if t := b.Touch; t != nil {
		ok = ok && n(t.N) && f(t.RadiusVar, t.ForceVar)
	}
	if d := b.Drag; d != nil {
		ok = ok && n(d.N, d.Overshoots) && f(d.PathLen, d.Straightness, d.SpeedCv, d.DurMs)
	}
	return ok
}

func validKey(k *signal.DeviceKey) bool {
	if k == nil {
		return true
	}
	if len(k.Kid) > 64 || len(k.Sig) > 128 || !okStr(k.Kid) || !okStr(k.Sig) {
		return false
	}
	if j := k.JWK; j != nil && (len(j.Kty) > 8 || len(j.Crv) > 8 || len(j.X) > 64 || len(j.Y) > 64 || !okStr(j.X) || !okStr(j.Y) || !okStr(j.Kty) || !okStr(j.Crv)) {
		return false
	}
	return true
}
