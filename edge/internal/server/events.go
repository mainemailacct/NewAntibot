package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"net/http"
	"strconv"
	"sync"
	"time"

	"antibot/decision/engine"
	"antibot/decision/signal"
	"antibot/internal/contract"
)

// buildEvent assembles the decision event for t (architecture §10).
func (h *Handler) buildEvent(t *hit, evType, action, outcome, destURL string) *contract.DecisionEvent {
	rc := t.rc
	now := h.now().UTC()
	ev := &contract.DecisionEvent{
		EventID:           newID(),
		EventType:         evType,
		TS:                now,
		RequestID:         rc.RequestID,
		OrgID:             rc.OrgID,
		LinkID:            rc.LinkID,
		Host:              h.hostLabel(t),
		Slug:              t.slug,
		Action:            action,
		Outcome:           outcome,
		Country:           rc.Enrich.Country,
		ASN:               rc.Enrich.ASN,
		ASNClass:          string(rc.Enrich.ASNClass),
		DeviceType:        rc.Enrich.Device.Type,
		OS:                rc.Enrich.Device.OS,
		Browser:           rc.Enrich.Device.Browser,
		BrowserMajor:      rc.Enrich.Device.BrowserMajor,
		InApp:             rc.Enrich.Device.InApp,
		IPHash:            rc.IPHash,
		JA4:               rc.Attrs["ja4"],
		JA3Hash:           rc.Attrs["ja3"],
		H2FP:              rc.Attrs["h2_fp"],
		HeaderFP:          rc.Attrs["header_fp"],
		TCPOS:             rc.Attrs["tcp_os"],
		UAHash:            uaHash(rc.UserAgent),
		Phase:             phaseOf(t),
		DeviceHash:        t.deviceHash,
		SensorMS:          t.sensorMS,
		SensorBuild:       t.sensorBuild,
		Kid:               t.kid,
		PowMS:             t.powMS,
		Variant:           t.variant,
		CaptchaProvider:   t.capProv,
		CaptchaStatus:     t.capStatus,
		InteractiveReason: t.interReason,
		Signals:           []contract.SignalRecord{},
		Degraded:          []string{},
	}
	if destURL != "" {
		ev.DestHost = urlHost(destURL)
	}
	if t.res != nil {
		l := t.res.Link
		ev.Mode, ev.ChallengeType, ev.BotAction = l.Protection.Mode, l.Protection.ChallengeType, l.Protection.BotAction
		if t.policy.Mode != "" {
			ev.Mode, ev.ChallengeType, ev.BotAction = string(t.policy.Mode), string(t.policy.ChallengeType), string(t.policy.BotAction)
		}
	}
	if d := t.dec; d != nil {
		ev.Risk = clampRisk(d.Risk)
		if !math.IsNaN(d.LogOdds) && !math.IsInf(d.LogOdds, 0) {
			ev.LogOdds = d.LogOdds
		}
		ev.Category = string(d.Category)
		ev.ModelLogOdds, ev.ModelVersion, ev.ModelApplied = finite(d.ModelLogOdds), d.ModelVersion, d.ModelApplied
		ev.VerifiedAgent = d.Category == signal.CatVerifiedAgent
		ev.Whitelisted = d.Action == engine.ActionWhitelist
		ev.EngineVersion = d.EngineVersion
		if d.ChallengeType != "" {
			ev.ChallengeType = string(d.ChallengeType)
		}
		if len(d.Degraded) > 0 {
			ev.Degraded = append(ev.Degraded, d.Degraded...)
		}
		if len(d.Contributions) > 0 {
			ev.Signals = make([]contract.SignalRecord, 0, len(d.Contributions))
			for _, c := range d.Contributions {
				ev.Signals = append(ev.Signals, contract.SignalRecord{
					ID: c.SignalID, Layer: uint8(c.Layer), Score: finite(c.Score), Conf: finite(c.Confidence),
					Weight: finite(c.Weight), Points: finite(c.Points),
				})
			}
		}
		if len(d.Features) > 0 {
			ev.Features = make(map[string]float64, len(d.Features))
			for k, v := range d.Features {
				ev.Features[k] = finite(v)
			}
		}
	}
	if ev.EngineVersion == "" {
		ev.EngineVersion = "edge"
	}
	act := engine.Action(action)
	ev.IsHuman = (act == engine.ActionAllow || act == engine.ActionWhitelist) && !ev.VerifiedAgent
	if evType == contract.EventTypeChallengePass {
		ev.IsHuman = true
	}
	if us := time.Since(t.start).Microseconds(); us > 0 {
		ev.LatencyUS = uint32(min(us, math.MaxUint32))
	}
	return ev
}

func phaseOf(t *hit) string {
	if t.phase == "" {
		return contract.PhaseRequest
	}
	return t.phase
}

func (h *Handler) hostLabel(t *hit) string {
	if t.res != nil {
		return t.res.HostKey
	}
	for _, d := range h.cfg.DefaultHosts {
		if d == t.host {
			return contract.DefaultHostKey
		}
	}
	return t.host
}

func finite(f float64) float64 {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return 0
	}
	return f
}

func clampRisk(r float64) float64 { return math.Max(0, math.Min(100, finite(r))) }

func uaHash(ua string) string {
	sum := sha256.Sum256([]byte(ua))
	return hex.EncodeToString(sum[:])[:16]
}

// ---- dev ring buffer (AB_DEV_DEBUG=1, AB_ENV=dev) ----

type devSignal struct {
	ID     string  `json:"id"`
	Points float64 `json:"points"`
	Detail string  `json:"detail"`
}

type devDecision struct {
	RequestID       string             `json:"requestId"`
	TS              time.Time          `json:"ts"`
	Slug            string             `json:"slug"`
	Action          string             `json:"action"`
	Outcome         string             `json:"outcome"`
	Risk            float64            `json:"risk"`
	Category        string             `json:"category"`
	DestinationHost string             `json:"destinationHost"`
	Signals         []devSignal        `json:"signals"`
	Degraded        []string           `json:"degraded"`
	Phase           string             `json:"phase"`
	DeviceHash      string             `json:"deviceHash"`
	SensorMS        uint32             `json:"sensorMs"`
	Kid             string             `json:"kid,omitempty"`
	EscalatedBy     string             `json:"escalatedBy,omitempty"`
	ModelVersion    string             `json:"modelVersion,omitempty"`
	ModelLogOdds    float64            `json:"modelLogOdds,omitempty"`
	PowMS           uint32             `json:"powMs,omitempty"`
	Variant         *int               `json:"variant,omitempty"`      // sensor variant id of the event (T-041: dev evidence)
	Transport       string             `json:"transport,omitempty"`    // h1|h2|h3 (T-056: dev evidence for HTTP/3)
	ModelApplied    bool               `json:"modelApplied,omitempty"` // the ML adjustment was applied (active mode, org listed)
	CaptchaProvider string             `json:"captchaProvider,omitempty"`
	CaptchaStatus   string             `json:"captchaStatus,omitempty"`
	InteractiveWhy  string             `json:"interactiveReason,omitempty"`
	Perf            *signal.SensorPerf `json:"perf,omitempty"` // dev only: sensor timing telemetry
}

type ring struct {
	mu   sync.Mutex
	buf  []devDecision
	next int
	full bool
}

func newRing(n int) *ring { return &ring{buf: make([]devDecision, n)} }

func (r *ring) add(d devDecision) {
	r.mu.Lock()
	r.buf[r.next] = d
	r.next++
	if r.next == len(r.buf) {
		r.next, r.full = 0, true
	}
	r.mu.Unlock()
}

// recent returns up to limit entries, newest first, optionally filtered by slug.
func (r *ring) recent(slug string, limit int) []devDecision {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := r.next
	if r.full {
		n = len(r.buf)
	}
	out := make([]devDecision, 0, min(limit, n))
	for i := 0; i < n && len(out) < limit; i++ {
		idx := (r.next - 1 - i + len(r.buf)) % len(r.buf)
		if slug == "" || r.buf[idx].Slug == slug {
			out = append(out, r.buf[idx])
		}
	}
	return out
}

func devEntry(t *hit, ev *contract.DecisionEvent) devDecision {
	d := devDecision{
		RequestID: ev.RequestID, TS: ev.TS, Slug: ev.Slug, Action: ev.Action, Outcome: ev.Outcome,
		Risk: ev.Risk, Category: ev.Category, DestinationHost: ev.DestHost,
		Signals: []devSignal{}, Degraded: ev.Degraded,
		Phase: ev.Phase, DeviceHash: ev.DeviceHash, SensorMS: ev.SensorMS, Kid: ev.Kid, PowMS: ev.PowMS, Variant: ev.Variant, ModelApplied: ev.ModelApplied, CaptchaProvider: ev.CaptchaProvider, CaptchaStatus: ev.CaptchaStatus, InteractiveWhy: ev.InteractiveReason, Perf: t.perf, Transport: t.rc.Transport,
	}
	if t.dec != nil {
		d.EscalatedBy, d.ModelVersion, d.ModelLogOdds = t.dec.EscalatedBy, t.dec.ModelVersion, t.dec.ModelLogOdds
		for _, c := range t.dec.Contributions {
			d.Signals = append(d.Signals, devSignal{ID: c.SignalID, Points: c.Points, Detail: c.Detail})
		}
	}
	return d
}

func (h *Handler) serveDevDecisions(w http.ResponseWriter, r *http.Request) {
	if h.ring == nil {
		h.notFound(w)
		return
	}
	limit := 100
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 {
		limit = min(v, 10_000)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(h.ring.recent(r.URL.Query().Get("slug"), limit))
}
