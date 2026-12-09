package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"

	"antibot/decision/engine"
	"antibot/decision/signal"
	"antibot/edge/internal/config"
	"antibot/internal/contract"
)

// Click id, landing beacon and conversion pixel (architecture 16.6).

const (
	beaconRatePerMin = 120 // POST /__ab/b/collect per ipHash and minute
	pixelRatePerMin  = 300 // GET /__ab/px per ipHash and minute
	rateWindow       = time.Minute
	trackRedisTO     = 150 * time.Millisecond
	maxConvID        = 128
)

// pixelGIF is the 1x1 transparent GIF.
var pixelGIF, _ = base64.StdEncoding.DecodeString("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")

// ConversionSink is implemented by event sinks that can publish conversions (events.Publisher does).
type ConversionSink interface {
	PublishConversion(ev *contract.ConversionEvent) bool
}

func clickIDParam(tr *contract.Tracking) string {
	p := tr.ClickIDParam
	if p == "" || len(p) > 32 {
		return contract.DefaultClickIDParam
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return contract.DefaultClickIDParam
		}
	}
	return p
}

// attachCID appends <clickIdParam>=<cid> to a destination URL and stores ab:cid:{rid} (TTL 7 d). It is called at
// every final ALLOW that redirects to the link's destination or a targeted destination (request, sensor and
// challenge phases) and never for decoys or fallbacks. An existing query parameter of the same name is replaced
// (the platform id wins over whatever the visitor or the destination URL carried), all other parameters are kept
// untouched. Links without tracking.clickId / tracking.beacon are returned unchanged.
func (h *Handler) attachCID(t *hit, loc string) string {
	l := t.res.Link
	tr := l.Tracking
	if tr == nil || (!tr.ClickID && !tr.Beacon) {
		return loc
	}
	u, ok := parseHTTPURL(loc)
	if !ok {
		return loc
	}
	rid := t.rc.RequestID
	rec := contract.CIDRecord{
		LID: l.ID, Org: l.OrgID, DH: t.deviceHash, KID: t.kid, DID: t.devID, IPH: t.rc.IPHash,
		DestHost: strings.ToLower(u.Hostname()), TS: h.now().UnixMilli(),
	}
	payload, err := json.Marshal(rec)
	if err == nil {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(t.r.Context()), sensorRedisTimeout)
		err = h.rdb.Set(ctx, contract.CIDKey(rid), payload, contract.CIDTTL).Err()
		cancel()
	}
	if err != nil {
		h.log.Warn("click id record failed", "err", err.Error())
		h.metrics.cidIssued.WithLabelValues("error").Inc()
	} else {
		h.metrics.cidIssued.WithLabelValues("ok").Inc()
	}
	param := clickIDParam(tr)
	cid := contract.SignCID(h.cfg.TokenKey, rid)
	kept := make([]string, 0, 4)
	for _, p := range splitQuery(u.RawQuery) {
		if p.key != param {
			kept = append(kept, p.raw)
		}
	}
	kept = append(kept, url.QueryEscape(param)+"="+cid)
	u.RawQuery = strings.Join(kept, "&")
	return u.String()
}

// ---- beacon script ----

func (h *Handler) serveBeaconJS(w http.ResponseWriter, r *http.Request) {
	b := h.bundle.current()
	if (r.Method != http.MethodGet && r.Method != http.MethodHead) || b == nil || b.beacon == nil {
		h.notFound(w)
		return
	}
	hd := w.Header()
	hd.Set("Access-Control-Allow-Origin", "*")
	hd.Set("Cross-Origin-Resource-Policy", "cross-origin")
	hd.Set("Cache-Control", "public, max-age=3600")
	hd.Set("ETag", b.beacon.etag)
	hd.Set("X-Content-Type-Options", "nosniff")
	if etagMatches(r.Header.Get("If-None-Match"), b.beacon.etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	hd.Set("Content-Type", "text/javascript; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(b.beacon.js)
	}
}

// ---- beacon collect ----

type beaconBody struct {
	V   int               `json:"v"`
	CID string            `json:"cid"`
	L6  *signal.Behavior  `json:"l6"`
	Nav *signal.BeaconNav `json:"nav"`
}

func (h *Handler) beaconResult(result string) { h.metrics.beacon.WithLabelValues(result).Inc() }

// rateLimited counts one event for (kind, ipHash) in a one-minute window; Redis errors never limit.
func (h *Handler) rateLimited(ctx context.Context, kind, iph string, max int64) bool {
	if iph == "" {
		return false
	}
	key := "ab:rl:" + kind + ":" + iph
	pipe := h.rdb.Pipeline()
	n := pipe.Incr(ctx, key)
	pipe.Expire(ctx, key, rateWindow)
	if _, err := pipe.Exec(ctx); err != nil {
		return false
	}
	return n.Val() > max
}

// serveBeaconCollect handles POST /__ab/b/collect. It answers 204 whatever happens (no oracle); the beacon is
// post-hoc: it never changes the redirect that already happened.
func (h *Handler) serveBeaconCollect(w http.ResponseWriter, r *http.Request) {
	hd := w.Header()
	hd.Set("Access-Control-Allow-Origin", "*")
	hd.Set("Cache-Control", "no-store")
	if r.Method == http.MethodOptions {
		hd.Set("Access-Control-Allow-Methods", "POST, OPTIONS")
		hd.Set("Access-Control-Allow-Headers", "content-type")
		hd.Set("Access-Control-Max-Age", "86400")
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	start := time.Now()
	// Read the body before answering: net/http may refuse body reads once the response is written.
	body, err := io.ReadAll(io.LimitReader(r.Body, contract.BeaconMaxBytes+1))
	w.WriteHeader(http.StatusNoContent)
	if err != nil || len(body) > contract.BeaconMaxBytes {
		h.beaconResult("too_large")
		return
	}
	var bb beaconBody
	if json.Unmarshal(body, &bb) != nil || bb.V != 1 || bb.CID == "" {
		h.beaconResult("bad_request")
		return
	}
	rid, err := h.verifyCID(bb.CID)
	if err != nil {
		h.beaconResult("bad_cid")
		return
	}
	if !validBehavior(bb.L6) || !validNav(bb.Nav) {
		h.beaconResult("bad_request")
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), h.budget+time.Second)
	defer cancel()
	rc := h.newRequestContext(r)
	if h.rateLimited(ctx, "b", rc.IPHash, beaconRatePerMin) {
		h.beaconResult("rate_limited")
		return
	}
	rec, ok := h.cidRecord(ctx, rid)
	if !ok {
		h.beaconResult("no_record")
		return
	}
	// The beacon runs on the operator's landing page: its Origin host must be the destination host (when present).
	if o := r.Header.Get("Origin"); o != "" && rec.DestHost != "" {
		if ou, perr := url.Parse(o); perr != nil || !strings.EqualFold(ou.Hostname(), rec.DestHost) {
			h.beaconResult("origin_mismatch")
			return
		}
	}
	// One beacon per click id.
	first, err := h.rdb.SetNX(ctx, contract.CIDSeenKey(rid), "1", contract.CIDSeenTTL).Result()
	if err != nil && !errors.Is(err, redis.Nil) {
		h.log.Warn("beacon seen marker failed", "err", err.Error())
		h.beaconResult("error")
		return
	}
	if !first {
		h.beaconResult("replay")
		return
	}

	t := &hit{r: r, rc: rc, start: start, host: config.NormalizeHost(r.Host), phase: contract.PhaseBeacon,
		devID: rec.DID, deviceHash: rec.DH, kid: rec.KID}
	rc.RequestID, rc.OrgID, rc.LinkID = rid, rec.Org, rec.LID
	if res, lerr := h.links.ResolveByID(ctx, rec.LID); lerr == nil {
		t.res, t.slug = res, res.Link.Slug
		t.policy = h.policy(res.Link)
		rc.OrgID = res.Link.OrgID
	} else {
		t.policy = engine.Policy{Mode: engine.ModeBalanced}
	}
	rc.Phase = signal.PhaseBeacon
	rc.Method, rc.Path = http.MethodGet, "/"+t.slug
	rc.Beacon = &signal.BeaconData{L6: bb.L6, Nav: bb.Nav}
	rc.Behavior = bb.L6
	rc.Attrs[signal.AttrDeviceID] = rec.DID
	h.setFingerprints(rc)

	dctx, dcancel := context.WithTimeout(ctx, h.sensorBud)
	dstart := time.Now()
	dec := h.eng.Decide(dctx, rc, t.policy)
	dcancel()
	h.metrics.decisionSecs.Observe(time.Since(dstart).Seconds())
	t.dec = &dec

	h.beaconResult("ok")
	h.metrics.beaconRisk.Observe(dec.Risk)
	ev := h.buildEvent(t, contract.EventTypeBehavior, string(dec.Action), "beacon", "")
	h.emit(ev)
	if h.ring != nil {
		h.ring.add(devEntry(t, ev))
	}
	h.observeBeacon(t, &dec)
}

// observeBeacon updates device and key history after a beacon decision: bot when the behaviour (or a flag) says bot,
// human only on positive evidence (l6.input.natural), otherwise nothing (the sensor phase already counted the click).
func (h *Handler) observeBeacon(t *hit, dec *engine.Decision) {
	verdict := VerdictUnknown
	switch {
	case dec.Action == engine.ActionDeceive || dec.Action == engine.ActionBlock:
		verdict = VerdictBot
	case dec.Action == engine.ActionAllow:
		for _, c := range dec.Contributions {
			if c.SignalID == "l6.input.natural" && c.Points < 0 {
				verdict = VerdictHuman
				break
			}
		}
	}
	if verdict == VerdictUnknown {
		return
	}
	h.observeKey(t, verdict)
	if t.deviceHash == "" {
		return
	}
	dh, iph, risk := t.deviceHash, t.rc.IPHash, dec.Risk
	h.async(func() {
		octx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		var err error
		if ro, ok := h.observer.(RiskObserver); ok {
			err = ro.ObserveRisk(octx, dh, iph, verdict, risk)
		} else {
			err = h.observer.Observe(octx, dh, iph, verdict)
		}
		if err != nil {
			h.log.Warn("beacon device observe failed", "err", err.Error())
		}
	})
}

func (h *Handler) cidRecord(ctx context.Context, rid string) (contract.CIDRecord, bool) {
	var rec contract.CIDRecord
	cctx, cancel := context.WithTimeout(ctx, trackRedisTO)
	defer cancel()
	raw, err := h.rdb.Get(cctx, contract.CIDKey(rid)).Bytes()
	if err != nil {
		if !errors.Is(err, redis.Nil) {
			h.log.Warn("click id lookup failed", "err", err.Error())
		}
		return rec, false
	}
	if json.Unmarshal(raw, &rec) != nil || rec.LID == "" || rec.Org == "" {
		return rec, false
	}
	return rec, true
}

func validNav(n *signal.BeaconNav) bool {
	if n == nil {
		return true
	}
	return n.Views >= 0 && n.Views <= 1000 && n.DwellMs >= 0 && n.DwellMs <= 86_400_000 && !math.IsNaN(n.DwellMs)
}

// ---- conversion pixel ----

// servePixel handles GET /__ab/px?cid=&v=&c=&id=: it always answers 200 with a 1x1 GIF (no oracle) and, for a valid
// click id, publishes a ConversionEvent (source pixel) on ab.events.conversion.v1.
func (h *Handler) servePixel(w http.ResponseWriter, r *http.Request) {
	hd := w.Header()
	hd.Set("Content-Type", "image/gif")
	hd.Set("Cache-Control", "no-store")
	hd.Set("Cross-Origin-Resource-Policy", "cross-origin")
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("Content-Length", strconv.Itoa(len(pixelGIF)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(pixelGIF)
	}
	if r.Method != http.MethodGet {
		return
	}
	q := r.URL.Query()
	rid, err := h.verifyCID(q.Get("cid"))
	if err != nil {
		h.metrics.pixel.WithLabelValues("bad_cid").Inc()
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), time.Second)
	defer cancel()
	_, client := h.clientIP(r)
	if h.rateLimited(ctx, "px", signal.HashIP(h.cfg.IPHashKey, client), pixelRatePerMin) {
		h.metrics.pixel.WithLabelValues("rate_limited").Inc()
		return
	}
	rec, ok := h.cidRecord(ctx, rid)
	if !ok {
		h.metrics.pixel.WithLabelValues("no_record").Inc()
		return
	}
	ev := &contract.ConversionEvent{
		EventID: newID(), TS: h.now().UTC(), OrgID: rec.Org, LinkID: rec.LID, RequestID: rid,
		ConversionID: rid, Value: parseValue(q.Get("v")), Currency: parseCurrency(q.Get("c")),
		Source: contract.ConversionSourcePixel,
	}
	if id := q.Get("id"); validConvID(id) {
		ev.ConversionID = id
	}
	if h.conv == nil || !h.conv.PublishConversion(ev) {
		h.metrics.pixel.WithLabelValues("dropped").Inc()
		return
	}
	h.metrics.pixel.WithLabelValues("ok").Inc()
}

func parseValue(s string) float64 {
	if s == "" {
		return 0
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > 1e12 {
		return 0
	}
	return v
}

func parseCurrency(s string) string {
	if len(s) != 3 {
		return ""
	}
	for i := 0; i < 3; i++ {
		if !(s[i] >= 'A' && s[i] <= 'Z' || s[i] >= 'a' && s[i] <= 'z') {
			return ""
		}
	}
	return strings.ToUpper(s)
}

func validConvID(s string) bool {
	if s == "" || len(s) > maxConvID {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == ':') {
			return false
		}
	}
	return true
}
