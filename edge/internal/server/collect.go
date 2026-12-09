package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/redis/go-redis/v9"

	"antibot/decision/engine"
	"antibot/decision/signal"
	"antibot/decision/signals/l1tls"
	"antibot/edge/internal/config"
	"antibot/edge/internal/variant"
	"antibot/internal/contract"
)

// rttSource is implemented by transport.ConnInfo.
type rttSource interface {
	TCPRTT() (time.Duration, bool)
}

// sensorInput is what the collect / nojs handlers extract from the request.
type sensorInput struct {
	ticket string
	env    *contract.SensorEnvelope // nil for the no-JS routes
	nojs   bool
	jsErr  bool // /__ab/s/nojs?e=1: the sensor reported a failure
}

func (h *Handler) countCollect(result string) { h.metrics.sensorCollect.WithLabelValues(result).Inc() }

// serveCollect handles POST /__ab/s/collect and answers {"u": url}.
func (h *Handler) serveCollect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	start := time.Now()
	defer func() { h.metrics.sensorCollectSecs.Observe(time.Since(start).Seconds()) }()
	body, err := io.ReadAll(io.LimitReader(r.Body, contract.MaxEnvelopeBytes+1))
	if err != nil || len(body) > contract.MaxEnvelopeBytes {
		h.countCollect("too_large")
		writeU(w, resolveDecoy(nil, nil, h.cfg.DefaultDecoyURL))
		return
	}
	var env contract.SensorEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		h.countCollect("bad_envelope")
		writeU(w, resolveDecoy(nil, nil, h.cfg.DefaultDecoyURL))
		return
	}
	loc := h.sensorPhase(w, r, sensorInput{ticket: env.T, env: &env}, start)
	writeU(w, loc)
}

// serveNoJS handles GET /__ab/s/nojs?t=<ticket>[&e=1] (a navigation: answers 302).
func (h *Handler) serveNoJS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	start := time.Now()
	defer func() { h.metrics.sensorCollectSecs.Observe(time.Since(start).Seconds()) }()
	q := r.URL.Query()
	loc := h.sensorPhase(w, r, sensorInput{ticket: q.Get("t"), nojs: true, jsErr: q.Get("e") == "1"}, start)
	hd := w.Header()
	hd.Set("Cache-Control", "no-store")
	hd.Set("Referrer-Policy", "no-referrer")
	hd.Set("Location", loc)
	w.WriteHeader(http.StatusFound)
}

// sensorPhase runs the sensor-phase decision (architecture 15.1) and returns
// the URL to send the visitor to. Cookies are set on w before it returns. It
// never fails: any invalid input yields a decoy answer.
func (h *Handler) sensorPhase(w http.ResponseWriter, r *http.Request, in sensorInput, start time.Time) string {
	rc := h.newRequestContext(r)
	defaultDecoy := resolveDecoy(nil, nil, h.cfg.DefaultDecoyURL)
	tk, terr := h.verifyTicket(in.ticket, rc.ReceivedAt)
	if terr != nil && !errors.Is(terr, contract.ErrTicketExpired) {
		h.countCollect("bad_ticket") // unattributable: no event, no link
		return defaultDecoy
	}
	ctx := r.Context()
	t := &hit{w: w, r: r, rc: rc, start: start, host: config.NormalizeHost(r.Host), phase: contract.PhaseSensor}
	rc.RequestID, rc.LinkID = tk.RID, tk.LID

	status, result := "", ""
	snapDegraded := false // transient Redis error reading the snapshot: degrade instead of decoy (fix 1)
	invalid := func(reason string) {
		if status != signal.SensorStatusInvalid {
			status, result = signal.SensorStatusInvalid, reason
		}
	}
	if terr != nil {
		invalid("expired")
	}

	// Single-use snapshot (GETDEL): consumed even when the rest of the request is bad.
	var snap *contract.SensorSnapshot
	rctx, cancel := context.WithTimeout(ctx, sensorRedisTimeout)
	raw, gerr := h.rdb.GetDel(rctx, contract.SensorSnapshotKey(tk.TID)).Bytes()
	cancel()
	switch {
	case errors.Is(gerr, redis.Nil):
		invalid("replay")
	case gerr != nil:
		// Not a missing/consumed snapshot (that stays "invalid": replay protection): the store is
		// unreachable, so a possibly-human visitor must not be decoyed. Rebuild from the ticket + link,
		// score with an empty Prior and mark the decision degraded (architecture 6.2 rules apply).
		h.log.Warn("sensor snapshot read failed", "err", gerr.Error())
		snapDegraded = true
	default:
		var s contract.SensorSnapshot
		if json.Unmarshal(raw, &s) != nil || s.RID != tk.RID || s.LinkID != tk.LID {
			invalid("bad_snapshot")
		} else {
			snap = &s
		}
	}
	if snapDegraded {
		h.countCollect("snapshot_degraded")
	}
	if snap != nil {
		rc.OrgID = snap.OrgID
		if !snap.TS.IsZero() {
			h.metrics.sensorRoundtrip.Observe(max(0, rc.ReceivedAt.Sub(snap.TS).Seconds()))
		}
	}

	// The link: needed for policy, destination and decoy.
	res, lerr := h.links.ResolveByID(ctx, tk.LID)
	if lerr != nil || res.Link.Status != contract.StatusActive || (res.Link.ExpiresAt != nil && !h.now().Before(*res.Link.ExpiresAt)) {
		if lerr != nil && !errors.Is(lerr, config.ErrNotFound) {
			h.log.Warn("sensor link lookup failed", "err", lerr.Error())
		}
		h.countCollect("link_unavailable")
		var link *contract.LinkConfig
		var dom *contract.DomainConfig
		if lerr == nil {
			t.res, t.slug = res, res.Link.Slug
			link, dom = res.Link, res.Domain
		}
		loc := h.decoyLocation(link, dom, rc.IPHash)
		h.setDeviceCookie(w, h.sig.newDeviceID())
		h.finishEv(t, contract.EventTypeChallengeFail, string(engine.ActionDeceive), "decoy", loc)
		return loc
	}
	t.res, t.slug = res, res.Link.Slug
	l := res.Link
	rc.OrgID = l.OrgID
	t.policy = h.policy(l)

	// Facts about the collect connection, then restore the phase-1 view.
	cs := h.connOf(r)
	ja4Sensor, _ := l1tls.Fingerprints(rc)
	var rtt time.Duration
	var rttOK bool
	if rs, ok := cs.(rttSource); ok {
		rtt, rttOK = rs.TCPRTT()
	}
	rc.TLS, rc.TCP, rc.H2 = nil, nil, nil
	rc.Phase = signal.PhaseSensor
	attrs := make(map[string]string, 16)
	if snapDegraded {
		rc.Method, rc.Path = http.MethodGet, "/"+l.Slug // query string and phase-1 view are lost with the snapshot
	}
	if snap != nil {
		rc.Method, rc.Path, rc.RawQuery = http.MethodGet, "/"+snap.Slug, snap.RawQuery
		rc.UserAgent = snap.UA
		rc.Headers = snapshotHeaders(snap)
		rc.Prior = priorSignals(snap.Prior)
		e := snap.Enrich
		rc.Enrich = signal.Enrichment{
			Country: e.Country, Region: e.Region, Timezone: e.Timezone, ASN: e.ASN,
			ASNClass: signal.ASNClass(e.ASNClass), IsPrivate: e.IsPrivate,
			Device: signal.DeviceInfo{
				Type: e.Device.Type, OS: e.Device.OS, OSVersion: e.Device.OSVersion, Browser: e.Device.Browser,
				BrowserVersion: e.Device.BrowserVersion, BrowserMajor: e.Device.BrowserMajor, InApp: e.Device.InApp,
			},
		}
		for k, v := range snap.Attrs {
			attrs[k] = v
		}
	}

	// Device identity: the cookie the sensor page set, else what the page minted.
	devID := ""
	cookieOK := false
	if c, ok := rc.Cookies[deviceCookie]; ok && h.sig.validDeviceID(c) {
		devID, cookieOK = c, true
	} else if snap != nil && snap.Attrs["device_id"] != "" {
		devID = snap.Attrs["device_id"]
	} else {
		devID = h.sig.newDeviceID()
	}
	t.devID = devID
	attrs["device_id"] = devID
	attrs[signal.AttrCookiePersisted] = "0"
	if cookieOK {
		attrs[signal.AttrCookiePersisted] = "1"
	}
	attrs[signal.AttrSubresJS] = signal.SubresSeen
	{
		cctx, ccancel := context.WithTimeout(ctx, sensorRedisTimeout)
		n, err := h.rdb.Exists(cctx, contract.SensorJSKey(devID)).Result()
		ccancel()
		if err == nil && n == 0 {
			attrs[signal.AttrSubresJS] = signal.SubresMissing
		} // Redis errors stay neutral ("seen"): never penalise the visitor for our outage
	}
	attrs[signal.AttrIPChanged] = "0"
	if tk.IPH != rc.IPHash {
		attrs[signal.AttrIPChanged] = "1"
	}
	// Polymorphic sensor: the ticket names the variant the page was served with; its validator comes from the current bundle.
	var vr *variant.Variant
	if tk.Var != nil {
		id := *tk.Var
		attrs[signal.AttrVariant] = strconv.Itoa(id)
		t.variant = &id
		if b := h.bundle.current(); b != nil && b.vars[id] != nil {
			vr = b.vars[id].v
		} else {
			invalid("variant") // a variant this build does not know: a forged or stale ticket pairing
		}
	}
	if ja4Sensor != "" {
		attrs[signal.AttrJA4Sensor] = ja4Sensor
	}
	if rttOK {
		attrs[signal.AttrTCPRTTMs] = strconv.FormatFloat(float64(rtt)/float64(time.Millisecond), 'f', 1, 64)
	}

	// Payload.
	var sd *signal.SensorData
	switch {
	case status == signal.SensorStatusInvalid:
	case in.nojs:
		status, result = signal.SensorStatusNoJS, "nojs"
		if in.jsErr {
			status, result = signal.SensorStatusError, "error"
		}
	default:
		var perr string
		sd, status, perr = h.openPayload(in.env, tk.TID, vr, tk.Var != nil)
		if perr != "" {
			sd = nil
			invalid(perr)
		} else {
			result = "ok"
			if status == signal.SensorStatusNoWebCrypto {
				result = "no_webcrypto"
			}
		}
	}
	rc.Sensor = sd
	h.applyPAT(ctx, attrs, tk.TID)
	attrs[signal.AttrSensorStatus] = status
	attrs[signal.AttrKeyStatus] = signal.KeyAbsent
	if sd != nil {
		rc.Behavior = sd.L6
		t.kid = h.applyKey(attrs, sd, tk.TID)
	}
	if sd != nil {
		if t.deviceHash = signal.DeviceHash(h.cfg.FPHashKey, sd); t.deviceHash != "" {
			attrs[signal.AttrDeviceHash] = t.deviceHash
		}
		t.sensorMS = uint32(math.Min(math.Max(sd.Dur, 0), 600_000))
		t.sensorBuild = sd.Build
		t.perf = sd.Perf
		h.observePerf(sd.Perf)
	}
	rc.Attrs = attrs
	h.countCollect(result)

	// rc is immutable from here on (see serveLink).
	enr := rc.Enrich
	dctx, dcancel := context.WithTimeout(ctx, h.sensorBud)
	dstart := time.Now()
	dec := h.eng.Decide(dctx, rc, t.policy)
	dcancel()
	h.metrics.decisionSecs.Observe(time.Since(dstart).Seconds())
	t.dec = &dec
	if snap != nil {
		for k, v := range snap.Features { // fix 3: the ML vector keeps phase-1 values the Prior replay cannot carry
			if dec.Features != nil && v > dec.Features[k] {
				dec.Features[k] = v
			}
		}
	}

	if snapDegraded {
		dec.Degraded = append(slices.Clone(dec.Degraded), "sensor-snapshot")
		sort.Strings(dec.Degraded)
		th := engine.EffectiveThresholds(t.policy)
		if dec.Action == engine.ActionAllow && dec.VetoedBy == "" && dec.Risk >= th.Challenge-engine.DegradeMargin &&
			t.policy.ChallengeType != engine.ChallengeNone {
			dec.Action = engine.ActionChallenge // 6.2 fail-safe; the sensor phase fails open on CHALLENGE (verdict unknown)
		}
	}
	forceDecoy := status == signal.SensorStatusInvalid
	action := dec.Action
	verdict := VerdictUnknown
	var loc, outcome, evType string
	// Escalation ladder (architecture 16.1): a still-ambiguous sensor phase becomes the PoW page
	// when the link's challengeType asks for it. No-JS / error visitors cannot solve PoW, a degraded
	// snapshot has no verdict to escalate and a missing challenge bundle disables the step: all fail open.
	escalated := false
	if !forceDecoy && action == engine.ActionChallenge && h.ladderFor(t.policy).Sensor == contract.StepPow {
		if snap != nil && !snapDegraded && status != signal.SensorStatusNoJS && status != signal.SensorStatusError {
			base := h.sensorSnapshotFor(snap, &dec, attrs)
			if u, oc, ok := h.issueSensorChallenge(t, base, &dec); ok {
				loc, outcome, evType, escalated = u, oc, contract.EventTypeDecision, true
			}
		}
		if !escalated {
			dec.Degraded = appendDegraded(dec.Degraded, "challenge")
		}
	}
	switch {
	case escalated:
		// action stays CHALLENGE: the challenge phase decides
	case !forceDecoy && (action == engine.ActionAllow || action == engine.ActionWhitelist || action == engine.ActionChallenge):
		evType = contract.EventTypeChallengePass
		if action != engine.ActionChallenge && !snapDegraded && status != signal.SensorStatusNoJS && status != signal.SensorStatusError {
			verdict = VerdictHuman
		}
		if action != engine.ActionWhitelist {
			// ALLOW, or CHALLENGE (still ambiguous): no escalation challenge exists in M2, so fail open (FP guardrail).
			action = engine.ActionAllow
		}
		loc, outcome, _ = h.sensorDestination(t, l, &enr, rc.RawQuery)
		http.SetCookie(w, &http.Cookie{
			Name: clearanceCookie, Value: h.sig.newClearance(rc.IPHash, devID, t.deviceHash, h.now()), Path: "/",
			MaxAge: int(clearanceTTL / time.Second), HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
		})
	default: // DECEIVE, BLOCK (any bot action) and every invalid request: always the decoy, never a 403
		evType, outcome = contract.EventTypeChallengeFail, "decoy"
		verdict = VerdictBot
		if action != engine.ActionDeceive && action != engine.ActionBlock {
			action = engine.ActionDeceive
		}
		loc = h.decoyLocation(l, res.Domain, rc.IPHash)
		if isNotFoundAction(t.policy) { // bot action notfound: back to the link's own URL, which now answers 404
			action, outcome, loc = engine.ActionBlock, contract.OutcomeBot404, nfPublicURL(r, l.Slug, rc.RawQuery)
			h.setNFMarker(l.ID, rc.IPHash)
		}
		if dec.Risk >= 90 {
			h.flag(rc, &dec, t.deviceHash)
		}
	}
	h.setDeviceCookie(w, devID)
	h.finishEv(t, evType, string(action), outcome, loc)
	h.observeKey(t, verdict)
	if dec.EscalatedBy != "" {
		h.metrics.escalated.WithLabelValues(dec.EscalatedBy).Inc()
	}

	if t.deviceHash != "" {
		dh, iph, risk := t.deviceHash, rc.IPHash, dec.Risk
		h.async(func() {
			octx, ocancel := context.WithTimeout(context.Background(), time.Second)
			defer ocancel()
			var err error
			if ro, ok := h.observer.(RiskObserver); ok {
				err = ro.ObserveRisk(octx, dh, iph, verdict, risk)
			} else {
				err = h.observer.Observe(octx, dh, iph, verdict)
			}
			if err != nil {
				h.log.Warn("device observe failed", "err", err.Error())
			}
		})
	}
	return loc
}

// sensorDestination is the M1 ALLOW destination logic (geo-fence, targeting, params).
func (h *Handler) sensorDestination(t *hit, l *contract.LinkConfig, enr *signal.Enrichment, rawQuery string) (loc, outcome string, ok bool) {
	if geoViolation(l.GeoFence, enr.Country) {
		return h.fallbackOrDecoy(t), "geofenced", false
	}
	loc, outcome, ok = h.destination(l, enr, rawQuery)
	if !ok {
		return h.fallbackOrDecoy(t), "fallback", false
	}
	h.countClick(l)
	return h.attachCID(t, loc), outcome, true
}

// openPayload decrypts and decodes the envelope. On failure the returned
// string names the metric reason.
func (h *Handler) openPayload(env *contract.SensorEnvelope, tid string, vr *variant.Variant, polymorphic bool) (sd *signal.SensorData, status, reason string) {
	status = signal.SensorStatusOK
	var pt []byte
	switch {
	case env == nil || env.V != 1:
		return nil, "", "bad_envelope"
	case env.Enc == "none":
		status = signal.SensorStatusNoWebCrypto
		pt = env.P
	case env.Enc != "":
		return nil, "", "bad_envelope"
	default:
		var err error
		pt, err = h.openSensorEnvelope(tid, *env)
		if err != nil {
			return nil, "", "decrypt"
		}
	}
	if len(pt) == 0 || len(pt) > contract.MaxSensorPayload3 {
		return nil, "", "bad_payload"
	}
	if polymorphic {
		if vr == nil {
			return nil, "", "variant"
		}
		var err error
		if pt, err = vr.Check(pt, tid); err != nil {
			return nil, "", "variant_" + variantReason(err)
		}
	}
	var d signal.SensorData
	if err := json.Unmarshal(pt, &d); err != nil || !validSensorData(&d) {
		return nil, "", "bad_payload"
	}
	return &d, status, ""
}

// Shape limits for the decoded payload (the schema allows arbitrarily long
// arrays; real browsers stay far below these).
const (
	maxStr   = 1024
	maxList  = 64
	maxFonts = 256
)

func okPerf(v float64) bool { return v >= 0 && v <= 600_000 && !math.IsNaN(v) }

func okStr(s string) bool { return len(s) <= maxStr && utf8.ValidString(s) }

func okStrs(l []string, max int) bool {
	if len(l) > max {
		return false
	}
	for _, s := range l {
		if !okStr(s) {
			return false
		}
	}
	return true
}

// validSensorData enforces size/shape limits on a decoded payload.
func validSensorData(d *signal.SensorData) bool {
	if d.V != 0 && d.V != 1 {
		return false
	}
	if !validBehavior(d.L6) || !validKey(d.Key) {
		return false
	}
	if d.Dur < 0 || d.Dur > 600_000 || math.IsNaN(d.Dur) || len(d.Build) > 64 || !okStr(d.Build) {
		return false
	}
	for _, c := range d.Build {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	if !okStrs(d.Err, maxList) {
		return false
	}
	if p := d.Perf; p != nil {
		if len(p.Probes) > maxList || !okPerf(p.Boot) || !okPerf(p.Enc) || !okPerf(p.Post) {
			return false
		}
		for k, v := range p.Probes {
			if len(k) > 32 || !okStr(k) || !okPerf(v) {
				return false
			}
		}
	}
	if l3 := d.L3; l3 != nil {
		if !okStrs(l3.AutoGlobals, maxList) || !okStrs(l3.NativeTamper, maxList) {
			return false
		}
		if hl := l3.Headless; hl != nil && (!okStr(hl.PermNotif) || !okStr(hl.PermQuery) || !okStr(hl.Visibility)) {
			return false
		}
		if l3.Iframe != nil && !okStrs(l3.Iframe.Diff, maxList) {
			return false
		}
	}
	if l4 := d.L4; l4 != nil {
		if (l4.Canvas != nil && !okStr(l4.Canvas.H)) ||
			(l4.WebGL != nil && (!okStr(l4.WebGL.Vendor) || !okStr(l4.WebGL.Renderer) || !okStr(l4.WebGL.H))) ||
			(l4.WebGPU != nil && (!okStr(l4.WebGPU.Vendor) || !okStr(l4.WebGPU.Arch))) ||
			(l4.Audio != nil && !okStr(l4.Audio.H)) ||
			(l4.HW != nil && !okStr(l4.HW.Platform)) ||
			(l4.MQ != nil && (!okStr(l4.MQ.Pointer) || !okStr(l4.MQ.Gamut))) {
			return false
		}
		if f := l4.Fonts; f != nil && (!okStr(f.H) || !okStrs(f.Found, maxFonts)) {
			return false
		}
		if w := l4.WebRTC; w != nil {
			if len(w.PublicIPs) > 8 {
				return false
			}
			for _, ip := range w.PublicIPs {
				if len(ip) > 64 {
					return false
				}
			}
		}
	}
	if l5 := d.L5; l5 != nil {
		if !okStr(l5.TZ) || !okStr(l5.Lang) || !okStr(l5.UA) || !okStrs(l5.Langs, 32) || len(l5.RTT) > 16 {
			return false
		}
		for _, v := range l5.RTT {
			if v < 0 || v > 600_000 || math.IsNaN(v) {
				return false
			}
		}
		if ud := l5.UAData; ud != nil {
			if len(ud.Brands) > 32 || !okStr(ud.Platform) {
				return false
			}
			for _, b := range ud.Brands {
				if !okStr(b.Brand) || !okStr(b.Version) {
					return false
				}
			}
		}
	}
	return true
}

// variantReason is the metric label of a variant.Check failure.
func variantReason(err error) string {
	switch {
	case errors.Is(err, variant.ErrUnmapped):
		return "unmapped"
	case errors.Is(err, variant.ErrNoToken), errors.Is(err, variant.ErrWrongVar):
		return "no_token"
	case errors.Is(err, variant.ErrBadToken):
		return "bad_token"
	default:
		return "payload"
	}
}
