package engine

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"sync/atomic"
	"time"

	"antibot/decision/signal"
)

// Defaults applied by New when the corresponding Config field is zero.
const (
	DefaultBias             = -3.0
	DefaultLayerCapPos      = 4.0
	DefaultLayerCapNeg      = 2.0
	DefaultCollectorTimeout = 25 * time.Millisecond
	// DefaultSensorCollectorTimeout bounds I/O collectors in the sensor phase.
	DefaultSensorCollectorTimeout = 50 * time.Millisecond
	DefaultVersion                = "heuristic-v1"

	// degradeMargin is how far below the challenge threshold a degraded
	// request still gets challenged instead of allowed.
	degradeMargin = 15.0
)

// Observer receives optional engine telemetry. Implementations must be
// goroutine-safe and fast; they are called on the request path.
type Observer interface {
	// CollectorDone is called once per collector per Decide. err is non-nil on
	// error, panic or timeout.
	CollectorDone(name string, d time.Duration, err error)
	// SignalHit is called for each emitted signal with a known ID.
	SignalHit(id string)
	// UnknownSignal is called for each emitted signal whose ID is not registered.
	UnknownSignal(id string)
}

// Stats is implemented by engines returned from New.
type Stats interface {
	// UnknownSignals returns how many signals with unregistered IDs were ignored.
	UnknownSignals() uint64
}

// Option customises an engine built with NewWithOptions.
type Option func(*engine)

// WithObserver installs an Observer.
func WithObserver(o Observer) Option { return func(e *engine) { e.obs = o } }

var errTimeout = errors.New("collector timeout")

type engine struct {
	cfg        Config
	enricher   signal.Enricher
	collectors []signal.Collector
	byPhase    map[signal.Phase][]int // collector indexes per phase (§15.2)
	inline     []bool                 // per collector: CPU-only, run without timeout
	featureIDs []string
	obs        Observer
	spans      SpanObserver
	unknown    atomic.Uint64
}

// New builds the engine, applying defaults and registering collector Defs.
func New(cfg Config, enricher signal.Enricher, collectors ...signal.Collector) (Engine, error) {
	return NewWithOptions(cfg, enricher, nil, collectors...)
}

// NewWithOptions is New with functional options.
func NewWithOptions(cfg Config, enricher signal.Enricher, opts []Option, collectors ...signal.Collector) (Engine, error) {
	if cfg.Bias == 0 {
		cfg.Bias = DefaultBias
	}
	if cfg.LayerCapPos <= 0 {
		cfg.LayerCapPos = DefaultLayerCapPos
	}
	if cfg.LayerCapNeg <= 0 {
		cfg.LayerCapNeg = DefaultLayerCapNeg
	}
	if cfg.CollectorTimeout <= 0 {
		cfg.CollectorTimeout = DefaultCollectorTimeout
	}
	if cfg.SensorCollectorTimeout <= 0 {
		cfg.SensorCollectorTimeout = DefaultSensorCollectorTimeout
	}
	if cfg.Version == "" {
		cfg.Version = DefaultVersion
	}
	if cfg.Registry == nil {
		cfg.Registry = signal.NewRegistry()
	}
	seen := make(map[string]struct{}, len(collectors))
	for _, c := range collectors {
		if c == nil {
			return nil, errors.New("engine: nil collector")
		}
		if _, dup := seen[c.Name()]; dup {
			return nil, fmt.Errorf("engine: duplicate collector name %q", c.Name())
		}
		seen[c.Name()] = struct{}{}
	}
	for _, c := range collectors {
		if err := cfg.Registry.Register(c.Defs()...); err != nil {
			return nil, fmt.Errorf("engine: register defs of %q: %w", c.Name(), err)
		}
	}
	e := &engine{cfg: cfg, enricher: enricher, collectors: append([]signal.Collector(nil), collectors...)}
	e.inline = make([]bool, len(e.collectors))
	for i, c := range e.collectors {
		e.inline[i] = signal.IsInline(c)
	}
	e.byPhase = map[signal.Phase][]int{signal.PhaseRequest: nil, signal.PhaseSensor: nil, signal.PhaseChallenge: nil, signal.PhaseBeacon: nil}
	for i, c := range e.collectors {
		for ph := range e.byPhase {
			if signal.RunsIn(c, ph) {
				e.byPhase[ph] = append(e.byPhase[ph], i)
			}
		}
	}
	for _, d := range cfg.Registry.All() {
		e.featureIDs = append(e.featureIDs, d.ID)
	}
	for _, o := range opts {
		if o != nil {
			o(e)
		}
	}
	return e, nil
}

func (e *engine) UnknownSignals() uint64 { return e.unknown.Load() }

type collectResult struct {
	idx  int
	sigs []signal.Signal
	err  error
	dur  time.Duration
}

// DegradeMargin is how far below the challenge threshold a degraded decision still escalates (architecture 6.2).
const DegradeMargin = degradeMargin

// EffectiveThresholds returns the thresholds Decide applies for p (explicit override or the mode default).
func EffectiveThresholds(p Policy) Thresholds {
	if p.Thresholds != nil {
		return *p.Thresholds
	}
	return defaultThresholds(p.Mode)
}

func defaultThresholds(m Mode) Thresholds {
	switch m {
	case ModeStrict:
		return Thresholds{Challenge: 30, Bot: 60}
	case ModePermissive:
		return Thresholds{Challenge: 70, Bot: 92}
	default:
		return Thresholds{Challenge: 45, Bot: 80}
	}
}

// maxLayers sizes per-layer scratch arrays; layers outside 1..8 share bucket 0.
const maxLayers = 9

func layerIdx(l signal.Layer) int {
	if l < 1 || int(l) >= maxLayers {
		return 0
	}
	return int(l)
}

func clamp01(v float64) float64 {
	if math.IsNaN(v) || v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func sigmoid100(z float64) float64 { return 100 / (1 + math.Exp(-z)) }

// Decide implements Engine.
func (e *engine) Decide(ctx context.Context, rc *signal.RequestContext, p Policy) Decision {
	start := time.Now()
	if rc == nil {
		rc = &signal.RequestContext{}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	botAction := p.BotAction
	if botAction == "" {
		botAction = BotActionDecoy
	}
	phase := normalizePhase(rc.Phase)
	d := Decision{
		RequestID:     rc.RequestID,
		Phase:         phase,
		BotAction:     botAction,
		EngineVersion: e.cfg.Version,
		Features:      make(map[string]float64, len(e.featureIDs)),
		LayerTotals:   make(map[signal.Layer]float64, 4),
	}
	for _, id := range e.featureIDs {
		d.Features[id] = 0
	}
	var degraded []string

	// 1. Enrich.
	if e.enricher != nil {
		if err := e.safeEnrich(ctx, rc); err != nil {
			degraded = append(degraded, "enrich")
		}
	}

	// 2. Whitelist short-circuit.
	if e.cfg.Whitelist != nil && e.safeWhitelist(rc) {
		d.Action = ActionWhitelist
		d.VetoedBy = "whitelist"
		d.LogOdds = e.cfg.Bias
		d.Degraded = dedupSorted(degraded)
		d.Duration = time.Since(start)
		return d
	}

	// 3. Collect.
	results := e.collect(ctx, rc, e.byPhase[phase], &degraded)
	if phaseReplaysPrior(phase) {
		results = mergePrior(rc.Prior, results)
	}

	// 4-5. Score.
	disabled := toSet(p.DisabledSignals)
	var contribs []Contribution
	var vetoAllow, vetoBot string
	var vetoAllowCat, vetoBotCat signal.Category
	var layerPos, layerNeg [maxLayers]float64
	for _, sigs := range results {
		for i := range sigs {
			s := &sigs[i]
			def, ok := e.cfg.Registry.Lookup(s.ID)
			if !ok {
				e.unknown.Add(1)
				if e.obs != nil {
					e.obs.UnknownSignal(s.ID)
				}
				continue
			}
			if e.obs != nil {
				e.obs.SignalHit(s.ID)
			}
			sc, cf := clamp01(s.Score), clamp01(s.Confidence)
			if f := sc * cf; f > d.Features[s.ID] {
				d.Features[s.ID] = f
			}
			if _, off := disabled[s.ID]; off {
				continue
			}
			cat := s.Category
			if cat == signal.CatNone {
				cat = def.Category
			}
			switch s.Veto {
			case signal.VetoAllow:
				if vetoAllow == "" || s.ID < vetoAllow {
					vetoAllow, vetoAllowCat = s.ID, cat
				}
			case signal.VetoBot:
				if vetoBot == "" || s.ID < vetoBot {
					vetoBot, vetoBotCat = s.ID, cat
				}
			}
			w := def.DefaultWeight
			if ow, has := p.WeightOverrides[s.ID]; has {
				w = ow
			}
			detail := s.Detail
			if detail == "" {
				detail = def.Description
			}
			pts := w * sc * cf
			if math.IsNaN(pts) || math.IsInf(pts, 0) {
				pts = 0
			}
			if pts > 0 {
				layerPos[layerIdx(def.Layer)] += pts
			} else {
				layerNeg[layerIdx(def.Layer)] += pts
			}
			contribs = append(contribs, Contribution{
				SignalID: s.ID, Layer: def.Layer, Category: cat,
				Score: sc, Confidence: cf, Weight: w, Points: pts, Detail: detail,
			})
		}
	}
	var posScale, negScale [maxLayers]float64
	for l := range posScale {
		posScale[l], negScale[l] = 1, 1
		if layerPos[l] > e.cfg.LayerCapPos {
			posScale[l] = e.cfg.LayerCapPos / layerPos[l]
		}
		if -layerNeg[l] > e.cfg.LayerCapNeg {
			negScale[l] = e.cfg.LayerCapNeg / -layerNeg[l]
		}
	}
	kept := contribs[:0]
	for _, c := range contribs {
		if c.Points > 0 {
			c.Points *= posScale[layerIdx(c.Layer)]
		} else if c.Points < 0 {
			c.Points *= negScale[layerIdx(c.Layer)]
		}
		d.LayerTotals[c.Layer] += c.Points
		if c.Points != 0 {
			kept = append(kept, c)
		}
	}
	contribs = kept
	sort.SliceStable(contribs, func(i, j int) bool {
		ai, aj := math.Abs(contribs[i].Points), math.Abs(contribs[j].Points)
		if ai != aj {
			return ai > aj
		}
		return contribs[i].SignalID < contribs[j].SignalID
	})
	d.Contributions = contribs

	// 6. Log-odds and risk.
	// Sum in layer order for bit-exact determinism.
	z := e.cfg.Bias
	layers := make([]int, 0, len(d.LayerTotals))
	for l := range d.LayerTotals {
		layers = append(layers, int(l))
	}
	sort.Ints(layers)
	for _, l := range layers {
		z += d.LayerTotals[signal.Layer(l)]
	}
	if e.cfg.Model != nil && (p.ModelMode == ModelShadow || p.ModelMode == ModelActive) {
		adj, ver, err := e.modelAdjust(d.Features, z)
		if err != nil {
			degraded = append(degraded, "model")
		} else {
			d.ModelLogOdds, d.ModelVersion = adj, ver
			if p.ModelMode == ModelActive {
				d.ModelApplied = true
				z += adj
				d.Contributions = addModelContribution(d.Contributions, adj, ver)
			}
		}
	}
	d.LogOdds = z
	d.Risk = sigmoid100(z)

	// 7. Category and reasons.
	for _, c := range contribs {
		if c.Points > 0 {
			d.Category = c.Category
			break
		}
	}
	for _, c := range contribs {
		if c.Points > 0 {
			d.Reasons = append(d.Reasons, c.Detail)
			if len(d.Reasons) == 3 {
				break
			}
		}
	}
	d.Degraded = dedupSorted(degraded)

	// Policy.
	th := defaultThresholds(p.Mode)
	if p.Thresholds != nil {
		th = *p.Thresholds
	}
	ct := p.ChallengeType
	if ct == "" {
		ct = ChallengeInvisible
	}
	if p.Mode == ModePermissive && (ct == ChallengeInteractive || ct == ChallengeCaptcha) {
		ct = ChallengeInvisible
	}
	botAct := ActionDeceive
	if botAction != BotActionDecoy {
		botAct = ActionBlock
	}
	switch {
	case vetoAllow != "":
		d.Action, d.VetoedBy = ActionAllow, vetoAllow
		d.Category = vetoAllowCat
	case vetoBot != "":
		d.Action, d.VetoedBy = botAct, vetoBot
		if vetoBotCat != signal.CatNone {
			d.Category = vetoBotCat
		}
	case d.Risk >= th.Bot:
		d.Action = botAct
	case d.Risk >= th.Challenge:
		d.Action = ActionChallenge
	default:
		d.Action = ActionAllow
		if len(d.Degraded) > 0 && d.Risk >= th.Challenge-degradeMargin {
			d.Action = ActionChallenge
		}
	}
	if d.Action == ActionAllow && d.VetoedBy == "" && phase == signal.PhaseSensor && p.Mode != ModePermissive &&
		len(p.EscalateOn) > 0 && ct != ChallengeNone {
		if id := escalationSignal(contribs, p.EscalateOn); id != "" {
			d.Action, d.EscalatedBy = ActionChallenge, id
			reason := "escalated by " + id
			if len(d.Reasons) >= 3 {
				d.Reasons = d.Reasons[:2]
			}
			d.Reasons = append([]string{reason}, d.Reasons...)
		}
	}
	if d.Action == ActionChallenge {
		if ct == ChallengeNone {
			d.Action = ActionAllow
		} else {
			d.ChallengeType = ct
		}
	}
	d.Duration = time.Since(start)
	return d
}

// escalationSignal returns the first (largest |points|) positive contribution listed in on, or "".
func escalationSignal(cs []Contribution, on []string) string {
	for _, c := range cs {
		if c.Points <= 0 {
			continue
		}
		for _, id := range on {
			if id == c.SignalID {
				return id
			}
		}
	}
	return ""
}

// collect runs all collectors concurrently and returns signals in collector
// registration order. Collectors that fail or miss the deadline are appended
// to degraded. Late results land in a buffered channel and are dropped.
func (e *engine) collect(ctx context.Context, rc *signal.RequestContext, idxs []int, degraded *[]string) [][]signal.Signal {
	n := len(idxs)
	if n == 0 {
		return nil
	}
	timeout := e.cfg.CollectorTimeout
	if p := normalizePhase(rc.Phase); p != signal.PhaseRequest {
		timeout = e.cfg.SensorCollectorTimeout
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ch := make(chan collectResult, n)
	out := make([][]signal.Signal, n)
	done := make([]bool, n)
	// CPU-only collectors run inline below, after the I/O collectors are started, without a
	// timeout: they cannot fail open under CPU starvation (T-027b). They never see a
	// cancelled context either (they do no I/O and finish in microseconds).
	var inline []int
	pending := 0
	for i, ci := range idxs {
		if e.inline[ci] {
			inline = append(inline, i)
			continue
		}
		pending++
		go func(i int, c signal.Collector) {
			t0 := time.Now()
			r := collectResult{idx: i}
			defer func() {
				if rec := recover(); rec != nil {
					r.sigs, r.err = nil, fmt.Errorf("collector panic: %v", rec)
				}
				r.dur = time.Since(t0)
				ch <- r
			}()
			r.sigs, r.err = c.Collect(cctx, rc)
		}(i, e.collectors[ci])
	}
	if len(inline) > 0 {
		ictx := context.WithoutCancel(ctx)
		for _, i := range inline {
			name := e.collectors[idxs[i]].Name()
			t0 := time.Now()
			sigs, err := e.runInline(ictx, rc, e.collectors[idxs[i]])
			if e.obs != nil {
				e.obs.CollectorDone(name, time.Since(t0), err)
			}
			if err != nil {
				*degraded = append(*degraded, name) // a real error or panic, never a timeout
				continue
			}
			out[i] = sigs
		}
	}
	for got := 0; got < pending; {
		select {
		case r := <-ch:
			got++
			done[r.idx] = true
			name := e.collectors[idxs[r.idx]].Name()
			if r.err == nil && cctx.Err() != nil && r.dur >= timeout {
				// Finished after the deadline: treat as timed out.
				r.err = errTimeout
			}
			if e.obs != nil {
				e.obs.CollectorDone(name, r.dur, r.err)
			}
			if e.spans != nil {
				e.spans.CollectorSpan(ctx, name, r.dur, r.err)
			}
			if r.err != nil {
				*degraded = append(*degraded, name)
				continue
			}
			out[r.idx] = r.sigs
		case <-cctx.Done():
			for i, ok := range done {
				if !ok && !e.inline[idxs[i]] {
					name := e.collectors[idxs[i]].Name()
					*degraded = append(*degraded, name)
					if e.obs != nil {
						e.obs.CollectorDone(name, timeout, errTimeout)
					}
					if e.spans != nil {
						e.spans.CollectorSpan(ctx, name, timeout, errTimeout)
					}
				}
			}
			return out
		}
	}
	return out
}

// runInline runs a CPU-only collector on the calling goroutine, recovering panics.
func (e *engine) runInline(ctx context.Context, rc *signal.RequestContext, c signal.Collector) (sigs []signal.Signal, err error) {
	defer func() {
		if rec := recover(); rec != nil {
			sigs, err = nil, fmt.Errorf("collector panic: %v", rec)
		}
	}()
	return c.Collect(ctx, rc)
}

func (e *engine) safeEnrich(ctx context.Context, rc *signal.RequestContext) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("enricher panic: %v", r)
		}
	}()
	return e.enricher.Enrich(ctx, rc)
}

func (e *engine) safeWhitelist(rc *signal.RequestContext) (hit bool) {
	defer func() {
		if r := recover(); r != nil {
			hit = false
		}
	}()
	return e.cfg.Whitelist.Contains(rc.OrgID, rc.ClientIP)
}

func toSet(ss []string) map[string]struct{} {
	if len(ss) == 0 {
		return nil
	}
	m := make(map[string]struct{}, len(ss))
	for _, s := range ss {
		m[s] = struct{}{}
	}
	return m
}

func dedupSorted(ss []string) []string {
	if len(ss) == 0 {
		return nil
	}
	sort.Strings(ss)
	out := ss[:1]
	for _, s := range ss[1:] {
		if s != out[len(out)-1] {
			out = append(out, s)
		}
	}
	return out
}

// mergePrior returns the signal groups to score in the sensor phase: the
// phase-1 signals first, then each sensor-phase collector's output. A signal ID
// is scored at most once: the first occurrence wins (prior before new, then
// collector registration order), so a sensor collector can never re-emit a
// prior ID and the result is deterministic.
func mergePrior(prior []signal.Signal, results [][]signal.Signal) [][]signal.Signal {
	seen := make(map[string]struct{}, len(prior)+8)
	filter := func(in []signal.Signal) []signal.Signal {
		out := make([]signal.Signal, 0, len(in))
		for _, s := range in {
			if _, dup := seen[s.ID]; dup {
				continue
			}
			seen[s.ID] = struct{}{}
			out = append(out, s)
		}
		return out
	}
	groups := make([][]signal.Signal, 0, len(results)+1)
	groups = append(groups, filter(prior))
	for _, r := range results {
		groups = append(groups, filter(r))
	}
	return groups
}

// normalizePhase maps unknown/empty phases to PhaseRequest (architecture 15.2, 16.1).
func normalizePhase(p signal.Phase) signal.Phase {
	switch p {
	case signal.PhaseSensor, signal.PhaseChallenge, signal.PhaseBeacon:
		return p
	}
	return signal.PhaseRequest
}

// phaseReplaysPrior reports whether rc.Prior is merged into the score in phase p:
// sensor and challenge phases replay it, the beacon phase scores behaviour only (16.1).
func phaseReplaysPrior(p signal.Phase) bool {
	return p == signal.PhaseSensor || p == signal.PhaseChallenge
}

// addModelContribution inserts the ml.model contribution keeping the |Points| desc order.
func addModelContribution(cs []Contribution, adj float64, version string) []Contribution {
	if adj == 0 {
		return cs
	}
	c := Contribution{
		SignalID: ModelContributionID, Score: adj, Confidence: 1, Weight: 1, Points: adj,
		Detail: fmt.Sprintf("ML model %s adjusts the log-odds by %+.3f", version, adj),
	}
	i := sort.Search(len(cs), func(i int) bool { return math.Abs(cs[i].Points) < math.Abs(adj) })
	cs = append(cs, Contribution{})
	copy(cs[i+1:], cs[i:])
	cs[i] = c
	return cs
}
