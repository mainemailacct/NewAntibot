package server

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	mrand "math/rand/v2"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"antibot/decision/engine"
	"antibot/decision/signal"
	"antibot/internal/contract"
)

var degradedSensor = []string{"sensor"}

const sensorRedisTimeout = 150 * time.Millisecond

// requestPhaseSensor implements the request-phase exits of architecture 15.1
// after the phase-1 Decide. It returns true when it wrote the response (the
// sensor page). It returns false to let the M1 flow continue, in which case
// t.clearOK / t.dec.Degraded may have been updated.
func (h *Handler) requestPhaseSensor(t *hit) bool {
	dec, l := t.dec, t.res.Link
	mode := contract.ResolveSensorMode(l.Protection.Mode, l.Protection.Sensor, l.Protection.ChallengeType)
	if mode == contract.SensorOff {
		return false
	}
	switch dec.Action {
	case engine.ActionWhitelist, engine.ActionDeceive, engine.ActionBlock:
		return false // whitelist and bot actions never see a sensor page
	case engine.ActionAllow:
		if dec.VetoedBy != "" {
			return false // VetoAllow (verified agent): the anti-cloaking guarantee
		}
	}
	if t.rc.Attrs["clearance"] == "valid" {
		t.clearOK = true // fast path: decide on phase-1 signals only
		return false
	}
	if mode == contract.SensorAdaptive && dec.Action != engine.ActionChallenge {
		return false
	}
	b := h.bundle.current()
	if b == nil || !h.serveSensorPage(t, b) {
		if len(dec.Degraded) == 0 {
			dec.Degraded = degradedSensor // shared, read-only
		} else {
			dec.Degraded = append(slices.Clone(dec.Degraded), "sensor")
		}
		return false
	}
	return true
}

// serveSensorPage writes the snapshot and the sensor page. It returns false
// (before writing anything to the response) when the ticket store is unavailable.
func (h *Handler) serveSensorPage(t *hit, b *sensorBundle) bool {
	rc, dec := t.rc, t.dec
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	tid := b64.EncodeToString(raw[:])
	now := h.now()
	// Polymorphic sensor (architecture 16.3): a uniformly random variant per page, carried in the signed ticket.
	var varID *int
	scriptName, scriptSRI := b.buildID+".js", b.sri
	if len(b.varIDs) > 0 {
		id := b.varIDs[mrand.IntN(len(b.varIDs))]
		varID = &id
		scriptName, scriptSRI = b.buildID+"."+strconv.Itoa(id)+".js", b.vars[id].sri
		t.variant = &id
	}
	ticket, err := contract.SignTicket(h.cfg.TokenKey, contract.Ticket{
		TID: tid, RID: rc.RequestID, LID: t.res.Link.ID, IPH: rc.IPHash, Exp: now.Add(contract.TicketTTL).Unix(), Var: varID,
	})
	if err != nil {
		return false
	}
	snap := h.buildSnapshot(t, now)
	payload, err := json.Marshal(snap)
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(t.r.Context(), sensorRedisTimeout)
	defer cancel()
	if err := h.rdb.Set(ctx, contract.SensorSnapshotKey(tid), payload, contract.SnapshotTTL).Err(); err != nil {
		h.log.Warn("sensor snapshot store failed", "err", err.Error())
		return false
	}

	var nb [16]byte
	_, _ = rand.Read(nb[:])
	nonce := b64.EncodeToString(nb[:])
	boot := contract.SensorBootstrap{T: ticket, K: base64.StdEncoding.EncodeToString(contract.DeriveSensorKey(h.cfg.TokenKey, tid))}
	// WebRTC/STUN is adaptive (T-027b): only visitors whose phase-1 risk reached the link's Challenge threshold get a STUN url.
	// Normal low-risk visitors never create an RTCPeerConnection (the first one in a cold browser stalls the main thread for seconds).
	if h.stunURL != "" && dec.Risk >= engine.EffectiveThresholds(t.policy).Challenge {
		boot.S = &h.stunURL
	}
	bj, _ := json.Marshal(boot) // json.Marshal escapes <, > and & so the data block cannot end early
	var sb strings.Builder
	sb.Grow(1100 + len(bj) + len(ticket))
	sb.WriteString(`<!doctype html><html><head><meta charset="utf-8"><meta name="robots" content="noindex"><title>Redirecting</title>`)
	sb.WriteString(`<noscript><meta http-equiv="refresh" content="0;url=` + contract.SensorNoJSPath + `?t=` + ticket + `"></noscript></head><body><p>Redirecting&hellip;</p>`)
	sb.WriteString(h.anchors(rc.RequestID, rc.IPHash, t.res.Link.ID, false))
	sb.WriteString(h.patImg(ticket))
	sb.WriteString(`<script id="` + contract.SensorBootID + `" type="application/json">`)
	sb.Write(bj)
	sb.WriteString(`</script><script nonce="` + nonce + `" src="` + contract.SensorPagePrefix + scriptName + `" integrity="` + scriptSRI + `" crossorigin="anonymous" defer></script>`)
	sb.WriteString(`<noscript><a href="` + contract.SensorNoJSPath + `?t=` + ticket + `">Continue</a></noscript></body></html>`)

	hd := t.w.Header()
	hd.Set("Content-Type", "text/html; charset=utf-8")
	hd.Set("Cache-Control", "no-store")
	hd.Set("Content-Security-Policy", h.sensorCSP(nonce))
	hd.Set("Referrer-Policy", contract.SensorReferrerPolicy)
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("X-Robots-Tag", "noindex")
	h.setDeviceCookie(t.w, t.devID)
	h.setDebug(t)
	t.w.WriteHeader(http.StatusOK)
	if t.r.Method != http.MethodHead {
		_, _ = io.WriteString(t.w, sb.String())
	}
	h.metrics.sensorPages.Inc()
	h.finish(t, string(dec.Action), "sensor", "")
	return true
}

// buildSnapshot captures the phase-1 state restored by the sensor phase.
func (h *Handler) buildSnapshot(t *hit, now time.Time) *contract.SensorSnapshot {
	rc, dec := t.rc, t.dec
	e := rc.Enrich
	s := &contract.SensorSnapshot{
		RID: rc.RequestID, LinkID: t.res.Link.ID, OrgID: t.res.Link.OrgID, Host: t.host, Slug: t.slug,
		RawQuery: rc.RawQuery, UA: rc.UserAgent,
		Enrich: contract.SnapshotEnrich{
			Country: e.Country, Region: e.Region, Timezone: e.Timezone, ASN: e.ASN, ASNClass: string(e.ASNClass), IsPrivate: e.IsPrivate,
			Device: contract.SnapshotDevice{
				Type: e.Device.Type, OS: e.Device.OS, OSVersion: e.Device.OSVersion, Browser: e.Device.Browser,
				BrowserVersion: e.Device.BrowserVersion, BrowserMajor: e.Device.BrowserMajor, InApp: e.Device.InApp,
			},
		},
		Attrs: make(map[string]string, 5),
		Prior: make([]contract.SnapshotSignal, 0, len(dec.Contributions)),
		Risk1: clampRisk(dec.Risk), LogOdds1: finite(dec.LogOdds), TS: now.UTC(),
	}
	for _, k := range [...]string{"device_id", "ja4", "ja3", "h2_fp", "header_fp"} {
		if v := rc.Attrs[k]; v != "" {
			s.Attrs[k] = v
		}
	}
	for _, hd := range rc.Headers {
		switch n := strings.ToLower(hd.Name); {
		case n == "accept-language":
			if s.AcceptLanguage == "" {
				s.AcceptLanguage = hd.Value
			}
		case strings.HasPrefix(n, "sec-ch-"):
			if s.CHHeaders == nil {
				s.CHHeaders = make(map[string]string, 8)
			}
			if _, dup := s.CHHeaders[n]; !dup {
				s.CHHeaders[n] = hd.Value
			}
		}
	}
	if len(dec.Features) > 0 {
		s.Features = make(map[string]float64, len(dec.Features))
		for k, v := range dec.Features {
			if v = finite(v); v != 0 {
				s.Features[k] = v // zeros are implied
			}
		}
	}
	for _, c := range dec.Contributions {
		s.Prior = append(s.Prior, contract.SnapshotSignal{
			ID: c.SignalID, Layer: uint8(c.Layer), Score: finite(c.Score), Conf: finite(c.Confidence),
			Category: string(c.Category), Detail: c.Detail,
		})
	}
	return s
}

// priorSignals converts the snapshot's phase-1 signals back into engine input.
func priorSignals(in []contract.SnapshotSignal) []signal.Signal {
	out := make([]signal.Signal, 0, len(in))
	for _, p := range in {
		out = append(out, signal.Signal{
			ID: p.ID, Layer: signal.Layer(p.Layer), Score: p.Score, Confidence: p.Conf, Veto: signal.Veto(p.Veto),
			Category: signal.Category(p.Category), Detail: p.Detail, Evidence: p.Evidence,
		})
	}
	return out
}

// snapshotHeaders rebuilds the header list the sensor phase exposes to collectors.
func snapshotHeaders(s *contract.SensorSnapshot) []signal.Header {
	out := make([]signal.Header, 0, 2+len(s.CHHeaders))
	if s.UA != "" {
		out = append(out, signal.Header{Name: "user-agent", Value: s.UA})
	}
	if s.AcceptLanguage != "" {
		out = append(out, signal.Header{Name: "accept-language", Value: s.AcceptLanguage})
	}
	names := make([]string, 0, len(s.CHHeaders))
	for k := range s.CHHeaders {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		out = append(out, signal.Header{Name: k, Value: s.CHHeaders[k]})
	}
	return out
}

// serveSensorJS serves GET /__ab/s/{buildId}.js.
func (h *Handler) serveSensorJS(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, contract.SensorPagePrefix)
	b := h.bundle.current()
	if (r.Method != http.MethodGet && r.Method != http.MethodHead) || b == nil {
		h.notFound(w)
		return
	}
	js, etag := b.js, b.etag
	switch {
	case name == b.buildID+".js":
	default:
		// /__ab/s/{buildId}.{id}.js: only variants the manifest lists, in canonical decimal form.
		mid, ok := strings.CutPrefix(name, b.buildID+".")
		mid, ok2 := strings.CutSuffix(mid, ".js")
		id, err := strconv.Atoi(mid)
		vb := b.vars[id]
		if !ok || !ok2 || err != nil || vb == nil || strconv.Itoa(id) != mid {
			h.notFound(w)
			return
		}
		js, etag = vb.js, vb.etag
	}
	// Record that this device fetched (or revalidated) the script, for 200 and 304 alike.
	if c, err := r.Cookie(deviceCookie); err == nil && h.sig.validDeviceID(c.Value) {
		ctx, cancel := context.WithTimeout(r.Context(), sensorRedisTimeout)
		if err := h.rdb.Set(ctx, contract.SensorJSKey(c.Value), "1", contract.SensorJSTTL).Err(); err != nil {
			h.log.Warn("sensor js marker failed", "err", err.Error())
		}
		cancel()
	}
	hd := w.Header()
	hd.Set("ETag", etag)
	hd.Set("Cache-Control", "no-cache")
	hd.Set("X-Content-Type-Options", "nosniff")
	if etagMatches(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	hd.Set("Content-Type", "text/javascript; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(js)
	}
}

// servePing answers the RTT probe.
func (h *Handler) servePing(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// sensorSnapshotFor builds the snapshot the challenge phase restores after a
// sensor-phase CHALLENGE: the phase-1 snapshot with the sensor-phase signals as
// Prior (architecture 16.1), the merged feature vector and the sensor-phase attrs.
func (h *Handler) sensorSnapshotFor(snap *contract.SensorSnapshot, dec *engine.Decision, attrs map[string]string) *contract.SensorSnapshot {
	s := *snap
	s.Prior = make([]contract.SnapshotSignal, 0, len(dec.Contributions))
	for _, c := range dec.Contributions {
		s.Prior = append(s.Prior, contract.SnapshotSignal{
			ID: c.SignalID, Layer: uint8(c.Layer), Score: finite(c.Score), Conf: finite(c.Confidence),
			Category: string(c.Category), Detail: c.Detail,
		})
	}
	s.Attrs = make(map[string]string, len(snap.Attrs)+4)
	for k, v := range snap.Attrs {
		s.Attrs[k] = v
	}
	for _, k := range [...]string{signal.AttrDeviceHash, signal.AttrKeyStatus, signal.AttrKid, signal.AttrSensorStatus, signal.AttrVariant, "device_id"} {
		if v := attrs[k]; v != "" {
			s.Attrs[k] = v
		}
	}
	if len(dec.Features) > 0 {
		s.Features = make(map[string]float64, len(dec.Features))
		for k, v := range dec.Features {
			if v = finite(v); v != 0 {
				s.Features[k] = v
			}
		}
	}
	return &s
}
