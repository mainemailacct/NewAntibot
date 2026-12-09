// Package server implements the edge HTTP handler: link resolution, decision,
// action execution (redirect / challenge / decoy / tarpit / block), events,
// metrics and the reserved routes.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"

	"antibot/decision/engine"
	"antibot/decision/pat"
	"antibot/decision/signal"
	"antibot/edge/internal/captcha"
	"antibot/edge/internal/config"
	"antibot/edge/internal/events"
	"antibot/internal/contract"
)

// LinkResolver resolves links (implemented by *config.Store).
type LinkResolver interface {
	Resolve(ctx context.Context, host, slug string) (*config.Resolved, error)
	ResolveByID(ctx context.Context, linkID string) (*config.Resolved, error)
}

// TarpitOptions tunes the tarpit (tests shorten these).
type TarpitOptions struct {
	Interval    time.Duration // time between bytes (default 250ms)
	MaxDuration time.Duration // max time a connection is held (default 30s)
}

// Options are the Handler dependencies.
type Options struct {
	Config     *config.Config
	Engine     engine.Engine
	Enricher   signal.Enricher // used for challenge verification (the engine enriches Decide requests itself)
	Links      LinkResolver
	Redis      redis.UniversalClient
	Events     events.Sink
	Metrics    *Metrics
	Log        *slog.Logger
	ConnLookup ConnLookup
	Now        func() time.Time
	Tarpit     TarpitOptions
	// PrevTokenKey is the previous AB_TOKEN_KEY during a rotation window (default: AB_TOKEN_KEY_PREV from the environment).
	PrevTokenKey []byte
	// DecideBudget bounds a Decide call (default CollectorTimeout + 75ms).
	DecideBudget time.Duration
	// Observer receives sensor-phase verdicts per device hash (default: no-op).
	Observer DeviceObserver
	// KeyObserver receives verified device keys after sensor/challenge decisions (default: no-op).
	KeyObserver KeyObserver
	// NavRecorder records navigation state for l8nav after request-phase decisions (default: no-op).
	NavRecorder NavRecorder
	// Whitelist is the per-org address whitelist; whitelisted addresses are never flagged by decoy hits (nil = none).
	Whitelist engine.WhitelistChecker
	// ModelMode resolves the ML scorer mode of an org (registry.Registry.ModeFor); nil = off.
	ModelMode func(orgID string) engine.ModelMode
	// Pool receives final verdicts for the cross-site pool (nil = off).
	Pool PoolObserver
	// STUNURL is the "stun:host:port" passed to the sensor page ("" = null).
	// Defaults to Config.STUNURL().
	STUNURL string
}

// Handler is the edge http.Handler.
type Handler struct {
	cfg        *config.Config
	eng        engine.Engine
	enricher   signal.Enricher
	links      LinkResolver
	rdb        redis.UniversalClient
	events     events.Sink
	metrics    *Metrics
	log        *slog.Logger
	connLookup ConnLookup
	now        func() time.Time
	tarpit     TarpitOptions
	budget     time.Duration
	sensorBud  time.Duration // Decide budget in the sensor phase
	sig        signer
	ring       *ring
	observer   DeviceObserver
	keyObs     KeyObserver
	nav        NavRecorder
	bundle     *bundleStore
	stunURL    string
	wl         engine.WhitelistChecker
	pool       PoolObserver
	modelMode  func(orgID string) engine.ModelMode
	pat        *pat.Verifier   // nil unless AB_PAT_ISSUERS is set
	conv       ConversionSink  // nil when the event sink cannot publish conversions
	capStore   *captcha.Store  // per-org external CAPTCHA settings (architecture 18.2)
	capClient  *captcha.Client // siteverify client
	cloakHTML  string          // resolved cloaking page (AB_CLOAK_HTML / AB_CLOAK_HTML_FILE); "" = the unknown-slug 404

	prevKey      []byte // previous AB_TOKEN_KEY (rotation window), nil when none
	tarpitActive atomic.Int64
	bg           chan func()
	stop         chan struct{}
	wg           sync.WaitGroup
	closeOnce    sync.Once
}

// NewHandler builds the Handler and starts its background workers.
func NewHandler(o Options) *Handler {
	h := &Handler{
		cfg: o.Config, eng: o.Engine, enricher: o.Enricher, links: o.Links, rdb: o.Redis,
		events: o.Events, metrics: o.Metrics, log: o.Log, connLookup: o.ConnLookup, now: o.Now,
		tarpit: o.Tarpit, budget: o.DecideBudget,
		sig:  signer{key: o.Config.TokenKey, prev: prevTokenKey(o)},
		bg:   make(chan func(), 1024),
		stop: make(chan struct{}),
	}
	h.prevKey = h.sig.prev
	if h.now == nil {
		h.now = time.Now
	}
	if h.log == nil {
		h.log = slog.Default()
	}
	if h.metrics == nil {
		h.metrics = NewMetrics()
	}
	if h.eng != nil {
		h.eng = WithDecisionMetrics(h.eng, h.metrics) // ab_decisions_total / ab_signal_hits_total at every Decide call site
	}
	if h.events == nil {
		h.events = &events.Discard{}
	}
	if h.tarpit.Interval <= 0 {
		h.tarpit.Interval = 250 * time.Millisecond
	}
	if h.tarpit.MaxDuration <= 0 {
		h.tarpit.MaxDuration = 30 * time.Second
	}
	if h.budget <= 0 {
		h.budget = o.Config.CollectorTimeout + 75*time.Millisecond
	}
	h.sensorBud = h.budget
	if o.DecideBudget <= 0 && o.Config.SensorTimeout > 0 {
		h.sensorBud = o.Config.SensorTimeout + 75*time.Millisecond
	}
	if h.cfg.DevDebug && h.cfg.IsDev() {
		h.ring = newRing(10_000)
	}
	h.observer = o.Observer
	if h.observer == nil {
		h.observer = noopObserver{}
	}
	h.keyObs = o.KeyObserver
	if h.keyObs == nil {
		h.keyObs = noopKeyObserver{}
	}
	h.nav = o.NavRecorder
	if h.nav == nil {
		h.nav = noopNavRecorder{}
	}
	h.wl, h.modelMode = o.Whitelist, o.ModelMode
	h.pool = o.Pool
	if len(o.Config.PATIssuers) > 0 {
		h.pat = pat.NewVerifier(o.Config.PATIssuers)
	}
	h.conv, _ = h.events.(ConversionSink)
	h.capStore = captcha.NewStore(h.rdb, o.Config.Captcha.Key, 15*time.Second)
	h.capClient = &captcha.Client{HTTP: &http.Client{}, URLs: o.Config.Captcha.VerifyURL, Dev: o.Config.IsDev(), Now: h.now}
	h.stunURL = o.STUNURL
	if h.stunURL == "" {
		h.stunURL = h.cfg.STUNURL()
	}
	h.bundle = newBundleStore(h.cfg.SensorDir, h.log)
	h.metrics.registerVariants(h.bundle)
	h.cloakHTML = loadCloakHTML(h.cfg.CloakHTML, h.cfg.CloakHTMLFile)
	for i := 0; i < 2; i++ {
		h.wg.Add(1)
		go func() {
			defer h.wg.Done()
			for {
				select {
				case f := <-h.bg:
					f()
				case <-h.stop:
					return
				}
			}
		}()
	}
	return h
}

// SetSTUNURL overrides the STUN URL advertised to the sensor page ("" = null).
// Call it before serving traffic.
func (h *Handler) SetSTUNURL(u string) { h.stunURL = u }

// Close stops background work and ends active tarpits.
func (h *Handler) Close() {
	h.closeOnce.Do(func() {
		close(h.stop)
		h.wg.Wait()
	})
}

// async runs f on a background worker; it is dropped when the queue is full.
func (h *Handler) async(f func()) {
	select {
	case h.bg <- f:
	default:
	}
}

// ServeHTTP implements http.Handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/healthz":
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
		return
	case "/readyz":
		h.serveReady(w, r)
		return
	case "/robots.txt":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write([]byte("User-agent: *\nDisallow: /\n"))
		return
	case "/favicon.ico":
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.WriteHeader(http.StatusNoContent)
		return
	case "/__ab/dev/decisions":
		h.serveDevDecisions(w, r)
		return
	case "/__ab/dev/as-ip":
		h.serveAsIP(w, r)
		return
	case contract.SensorCollectPath:
		h.serveCollect(w, r)
		return
	case contract.SensorNoJSPath:
		h.serveNoJS(w, r)
		return
	case contract.SensorPingPath:
		h.servePing(w, r)
		return
	case contract.PATPath:
		h.servePAT(w, r)
		return
	case contract.BeaconScriptPath:
		h.serveBeaconJS(w, r)
		return
	case contract.BeaconCollectPath:
		h.serveBeaconCollect(w, r)
		return
	case contract.ConversionPixelPath:
		h.servePixel(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, contract.HoneypotPrefix) {
		h.serveHoneypot(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, contract.DecoyPrefix) {
		h.serveDecoy(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, contract.ChallengePrefix) {
		h.serveChallengeRoute(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, contract.SensorPagePrefix) {
		h.serveSensorJS(w, r)
		return
	}
	h.serveLink(w, r)
}

func (h *Handler) serveReady(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 500*time.Millisecond)
	defer cancel()
	redisOK := h.rdb.Ping(ctx).Err() == nil
	natsOK := h.events.Healthy()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if !redisOK {
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	loaded, promised := h.bundle.variantCounts()
	_ = json.NewEncoder(w).Encode(map[string]bool{"redis": redisOK, "nats": natsOK, "sensorVariants": loaded == promised})
}

const notFoundBody = "<!doctype html><html><head><meta charset=\"utf-8\"><title>Not Found</title></head><body><h1>Not Found</h1></body></html>"

func (h *Handler) notFound(w http.ResponseWriter) {
	hd := w.Header()
	hd.Set("Content-Type", "text/html; charset=utf-8")
	hd.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte(notFoundBody))
}

// validSlug accepts [A-Za-z0-9_-]{1,64} and rejects the reserved "__ab" prefix.
func validSlug(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return !(len(s) >= 4 && s[:4] == "__ab")
}

// hit carries the per-request facts through the action functions.
type hit struct {
	w      http.ResponseWriter
	r      *http.Request
	rc     *signal.RequestContext
	res    *config.Resolved
	slug   string
	host   string
	start  time.Time
	devID  string
	policy engine.Policy
	dec    *engine.Decision // nil when no decision ran

	// Milestone 2 event fields (architecture 15.8). phase "" = request.
	phase       string
	deviceHash  string
	sensorMS    uint32
	sensorBuild string
	perf        *signal.SensorPerf // sensor timing telemetry (dev ring and metrics only)
	clearOK     bool               // valid clearance v2 on the request (sensor fast path)
	kid         string             // verified device-key id (sensor/challenge phases)
	powMS       uint32             // server-side PoW time, issue to verify
	variant     *int               // polymorphic sensor variant id (nil = none)

	// M5 event fields (architecture 18.2, 18.3).
	capProv     string // provider of the captcha page served or verified
	capStatus   string // solved | failed | error
	interReason string // escalation | link (interactive step issued)
}

func (h *Handler) serveLink(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	slug := ""
	if p := r.URL.Path; len(p) > 1 {
		slug = p[1:]
	}
	rc := h.newRequestContext(r)
	t := &hit{w: w, r: r, rc: rc, slug: slug, start: start, host: config.NormalizeHost(r.Host)}
	if !validSlug(slug) {
		h.recordNotFound(t)
		h.finishNone(t, "not_found")
		h.notFound(w)
		return
	}
	res, err := h.links.Resolve(r.Context(), r.Host, slug)
	if err != nil {
		if !errors.Is(err, config.ErrNotFound) {
			h.log.Warn("link lookup failed", "err", err.Error())
		} else {
			h.recordNotFound(t)
		}
		h.finishNone(t, "not_found")
		h.notFound(w)
		return
	}
	t.res = res
	l := res.Link
	rc.OrgID, rc.LinkID = l.OrgID, l.ID
	t.devID = h.setAttrs(rc)
	t.policy = h.policy(l)
	if l.Canary {
		rc.Attrs[signal.AttrCanary] = "1" // canary link (architecture 16.4): l8trap turns any request-phase click into l8.canary.hit
	}

	// Link state checks that need no decision.
	switch {
	case l.Status == contract.StatusDisabled || l.Status == contract.StatusDisabledAbuse:
		h.finishNone(t, "not_found")
		h.notFound(w)
		return
	case l.Status == contract.StatusPaused:
		h.unavailable(t, "paused")
		return
	case l.ExpiresAt != nil && !h.now().Before(*l.ExpiresAt):
		h.unavailable(t, "expired")
		return
	case l.ClickCap != nil && h.capReached(r.Context(), l):
		h.unavailable(t, "capped")
		return
	}

	// 404 marker from an earlier later-phase bot verdict (architecture 18.1): only notfound links, before any decision.
	if isNotFoundAction(t.policy) && h.hasNFMarker(r.Context(), l.ID, rc.IPHash) {
		h.botNotFound(t)
		return
	}

	h.setFingerprints(rc)
	// rc is IMMUTABLE from here on: collectors that ignore their context may
	// still be reading it after Decide returns. Everything below (events, logs,
	// destination) is built from the Decision and values captured above, and
	// must never write to rc (including rc.Attrs / rc.Headers).
	dctx, cancel := context.WithTimeout(r.Context(), h.budget)
	dstart := time.Now()
	dec := h.eng.Decide(dctx, rc, t.policy)
	cancel()
	h.metrics.decisionSecs.Observe(time.Since(dstart).Seconds())
	t.dec = &dec
	if dec.Risk >= 90 && (dec.Action == engine.ActionBlock || dec.Action == engine.ActionDeceive) {
		h.flag(rc, &dec, "")
	}

	// Cloaking of verified crawlers / link-preview bots (AB_CLOAK_VERIFIED_AGENTS): answer the
	// cloaking page instead of the destination. Humans still reach the destination; other bots
	// keep the link's own bot action.
	if h.cloakVerified(t) {
		return
	}

	h.recordNav(t)
	h.flagCanary(t)

	if h.requestPhaseSensor(t) {
		return
	}
	switch dec.Action {
	case engine.ActionChallenge:
		if t.clearOK {
			h.allow(t) // valid clearance: no interstitial of any kind (architecture 15.1)
			return
		}
		h.requestChallenge(t)
	case engine.ActionDeceive:
		h.decoy(t, string(engine.ActionDeceive))
	case engine.ActionBlock:
		switch t.policy.BotAction {
		case engine.BotActionBlock:
			h.block(t)
		case engine.BotActionTarpit:
			h.doTarpit(t)
		case engine.BotActionNotFound:
			h.botNotFound(t)
		default:
			h.decoy(t, string(engine.ActionBlock))
		}
	default: // ALLOW, WHITELIST and anything unexpected fail open
		h.allow(t)
	}
}

// policy is policyFor plus the edge-level settings: the escalation floor (AB_ESCALATE_ON, never permissive) and the
// per-org ML model mode.
func (h *Handler) policy(l *contract.LinkConfig) engine.Policy {
	p := policyFor(l)
	p.EscalateOn = h.cfg.EscalateFor(string(p.Mode))
	if h.modelMode != nil {
		p.ModelMode = h.modelMode(l.OrgID)
	}
	return p
}

func policyFor(l *contract.LinkConfig) engine.Policy {
	p := engine.Policy{
		Mode:          engine.Mode(l.Protection.Mode),
		ChallengeType: engine.ChallengeType(l.Protection.ChallengeType),
		BotAction:     engine.BotAction(l.Protection.BotAction),
	}
	if o := l.Protection.Overrides; o != nil {
		p.WeightOverrides = o.Weights
		p.DisabledSignals = o.Disabled
	}
	switch p.Mode {
	case engine.ModeStrict, engine.ModeBalanced, engine.ModePermissive:
	default:
		p.Mode = engine.ModeBalanced
	}
	switch p.ChallengeType {
	case engine.ChallengeNone, engine.ChallengeInvisible, engine.ChallengePoW, engine.ChallengeInteractive, engine.ChallengeCaptcha:
	default:
		p.ChallengeType = engine.ChallengeInvisible
	}
	switch p.BotAction {
	case engine.BotActionDecoy, engine.BotActionTarpit, engine.BotActionBlock, engine.BotActionNotFound:
	default:
		p.BotAction = engine.BotActionDecoy
	}
	return p
}

func (h *Handler) capReached(ctx context.Context, l *contract.LinkConfig) bool {
	cctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	n, err := h.rdb.Get(cctx, contract.ClicksKey(l.ID)).Int64()
	if err != nil {
		return false // fail open on Redis errors / missing counter
	}
	return n >= *l.ClickCap
}

func (h *Handler) countClick(l *contract.LinkConfig) {
	id := l.ID
	h.async(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := h.rdb.Incr(ctx, contract.ClicksKey(id)).Err(); err != nil {
			h.log.Warn("click counter failed", "err", err.Error())
		}
	})
}

// ---- responses ----

func (h *Handler) setDeviceCookie(w http.ResponseWriter, id string) {
	http.SetCookie(w, &http.Cookie{
		Name: deviceCookie, Value: id, Path: "/", MaxAge: deviceCookieS,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
	})
}

// redirect writes the uniform 302 used for destinations and decoys.
func (h *Handler) redirect(t *hit, loc string) {
	hd := t.w.Header()
	hd.Set("Cache-Control", "no-store")
	hd.Set("Location", loc)
	h.setDeviceCookie(t.w, t.devID)
	h.setDebug(t)
	t.w.WriteHeader(http.StatusFound)
}

// allow handles ALLOW/WHITELIST: geo-fence, targeting, params, click count.
func (h *Handler) allow(t *hit) {
	l := t.res.Link
	dec := t.dec
	action := string(dec.Action)
	if dec.Action != engine.ActionWhitelist {
		action = string(engine.ActionAllow)
	}
	if geoViolation(l.GeoFence, t.rc.Enrich.Country) {
		loc := h.fallbackOrDecoy(t)
		h.redirect(t, loc)
		h.finish(t, action, "geofenced", loc)
		return
	}
	loc, outcome, ok := h.destination(l, &t.rc.Enrich, t.rc.RawQuery)
	if !ok { // misconfigured destination: use fallback / decoy rather than failing
		loc = h.fallbackOrDecoy(t)
		h.redirect(t, loc)
		h.finish(t, action, "fallback", loc)
		return
	}
	loc = h.attachCID(t, loc)
	h.redirect(t, loc)
	h.countClick(l)
	h.finish(t, action, outcome, loc)
}

// destination computes the final destination URL for an allowed visitor.
func (h *Handler) destination(l *contract.LinkConfig, e *signal.Enrichment, rawQuery string) (loc, outcome string, ok bool) {
	raw, targeted := pickTarget(l, e)
	u, valid := parseHTTPURL(raw)
	if !valid {
		return "", "", false
	}
	outcome = "destination"
	if targeted {
		outcome = "targeted"
	}
	return buildDestination(u, rawQuery, l.ParamMode, l.AppendParams), outcome, true
}

func (h *Handler) fallbackOrDecoy(t *hit) string {
	if l := t.res.Link; l.FallbackURL != nil {
		if u, ok := parseHTTPURL(*l.FallbackURL); ok {
			return u.String()
		}
	}
	return h.decoyLocation(t.res.Link, t.res.Domain, t.rc.IPHash)
}

func (h *Handler) decoy(t *hit, action string) {
	loc := h.decoyLocation(t.res.Link, t.res.Domain, t.rc.IPHash)
	h.redirect(t, loc)
	h.finish(t, action, "decoy", loc)
}

func (h *Handler) block(t *hit) {
	hd := t.w.Header()
	hd.Set("Content-Type", "text/html; charset=utf-8")
	hd.Set("Cache-Control", "no-store")
	h.setDeviceCookie(t.w, t.devID)
	h.setDebug(t)
	t.w.WriteHeader(http.StatusForbidden)
	_, _ = t.w.Write([]byte("<!doctype html><html><head><meta charset=\"utf-8\"><title>Forbidden</title></head><body><h1>Forbidden</h1></body></html>"))
	h.finish(t, string(engine.ActionBlock), "block", "")
}

// unavailable handles paused / expired / capped links (no decision ran).
func (h *Handler) unavailable(t *hit, outcome string) {
	if l := t.res.Link; l.FallbackURL != nil {
		if u, ok := parseHTTPURL(*l.FallbackURL); ok {
			loc := u.String()
			h.redirect(t, loc)
			h.finishAt(t, "NONE", outcome, loc)
			return
		}
	}
	h.finishAt(t, "NONE", outcome, "")
	h.notFound(t.w)
}

// finishNone records a hit that never reached a decision (no link).
func (h *Handler) finishNone(t *hit, outcome string) { h.finishAt(t, "NONE", outcome, "") }

func (h *Handler) finish(t *hit, action, outcome, loc string) { h.finishAt(t, action, outcome, loc) }

// finishAt emits metrics, the event, the dev ring entry and the debug header.
func (h *Handler) finishAt(t *hit, action, outcome, loc string) {
	h.finishEv(t, contract.EventTypeDecision, action, outcome, loc)
}

// finishEv is finishAt with an explicit event type (sensor phase: challenge_pass/fail).
func (h *Handler) finishEv(t *hit, evType, action, outcome, loc string) {
	h.metrics.observeRequest(action, outcome, t.rc)
	ev := h.buildEvent(t, evType, action, outcome, loc)
	h.emit(ev)
	h.observePool(t, evType, action)
	if h.ring != nil {
		h.ring.add(devEntry(t, ev))
	}
}

func (h *Handler) emit(ev *contract.DecisionEvent) {
	if !h.events.Publish(ev) {
		h.metrics.EventDropped()
	}
}

// setDebug adds X-AB-Debug (dev only). It must run before headers are written.
func (h *Handler) setDebug(t *hit) {
	if h.ring == nil {
		return
	}
	risk, cat, action := 0.0, "", "NONE"
	if t.dec != nil {
		risk, cat, action = t.dec.Risk, string(t.dec.Category), string(t.dec.Action)
	}
	t.w.Header().Set("X-AB-Debug", "action="+action+"; risk="+strconv.FormatFloat(risk, 'f', 1, 64)+"; cat="+cat+"; req="+t.rc.RequestID)
}
