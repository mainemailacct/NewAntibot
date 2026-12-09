package server

import (
	"antibot/decision/engine"
	"antibot/decision/pool"
	"antibot/decision/signal"
	"antibot/internal/contract"
)

// PoolObserver receives final-verdict observations for the cross-site pool
// (architecture 17.3). Implementations must not block (pool.Reporter enqueues).
type PoolObserver interface {
	Observe(o pool.Observation)
}

// poolTrapVetoes are the signals whose veto makes a report severity 3.
var poolTrapVetoes = map[string]struct{}{
	"l8.honeypot.hit": {}, "l8.canary.hit": {}, "l7.pow.invalid": {}, "l7.key.invalid": {},
}

// observePool hands the final verdict of t to the pool observer. Only decision and
// challenge_fail events carry a final verdict; the observer applies the org mode.
func (h *Handler) observePool(t *hit, evType, action string) {
	if h.pool == nil || t.dec == nil || t.rc == nil {
		return
	}
	if evType != contract.EventTypeDecision && evType != contract.EventTypeChallengeFail {
		return
	}
	if action != string(engine.ActionBlock) && action != string(engine.ActionDeceive) {
		return
	}
	_, trap := poolTrapVetoes[t.dec.VetoedBy]
	h.pool.Observe(pool.Observation{
		OrgID:       t.rc.OrgID,
		Action:      action,
		TrapVeto:    trap,
		Verified:    t.dec.Category == signal.CatVerifiedAgent,
		Whitelisted: t.dec.Action == engine.ActionWhitelist,
		IPShared:    t.rc.Enrich.IsPrivate || t.rc.Enrich.ASNClass == "mobile",
		IPHash:      t.rc.IPHash,
		DeviceHash:  t.deviceHash,
		Kid:         t.kid,
	})
}
