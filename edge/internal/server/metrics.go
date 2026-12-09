package server

import (
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"antibot/decision/signal"
)

// Metrics holds the edge Prometheus instruments.
type Metrics struct {
	Reg            *prometheus.Registry
	requests       *prometheus.CounterVec
	decisionSecs   prometheus.Histogram
	collectorSecs  *prometheus.HistogramVec
	collectorErrs  *prometheus.CounterVec
	signalHits     *prometheus.CounterVec
	decisions      *prometheus.CounterVec
	phaseSecs      *prometheus.HistogramVec
	eventsDropped  prometheus.Counter
	tarpitActive   prometheus.Gauge
	cacheHits      prometheus.Counter
	cacheMisses    prometheus.Counter
	challengeCount *prometheus.CounterVec

	sensorPages       prometheus.Counter
	sensorCollect     *prometheus.CounterVec
	sensorCollectSecs prometheus.Histogram
	sensorRoundtrip   prometheus.Histogram
	stunRequests      *prometheus.CounterVec
	flagWritten       *prometheus.CounterVec
	flagSkipped       prometheus.Counter
	sensorPerf        *prometheus.HistogramVec

	powIssued     prometheus.Counter
	powVerifySecs prometheus.Histogram
	powResult     *prometheus.CounterVec
	puzzleIssued  prometheus.Counter
	puzzleResult  *prometheus.CounterVec
	keyStatus     *prometheus.CounterVec

	honeypot   *prometheus.CounterVec
	trapFlags  *prometheus.CounterVec
	canaryHits prometheus.Counter
	decoyPages *prometheus.CounterVec
	cidIssued  *prometheus.CounterVec
	beacon     *prometheus.CounterVec
	beaconRisk prometheus.Histogram
	pixel      *prometheus.CounterVec
	patResult  *prometheus.CounterVec
	escalated  *prometheus.CounterVec

	modelLoadErrors prometheus.Counter
	modelLoads      prometheus.Counter
	modelInfo       *prometheus.GaugeVec
	modelPredicts   *prometheus.CounterVec

	acmeCerts     *prometheus.CounterVec
	acmeCacheHits prometheus.Counter

	captchaVerify   *prometheus.CounterVec
	captchaSecs     *prometheus.HistogramVec
	captchaFallback *prometheus.CounterVec
}

// NewMetrics creates and registers all instruments on a fresh registry.
func NewMetrics() *Metrics {
	m := &Metrics{Reg: prometheus.NewRegistry()}
	m.requests = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "ab_edge_requests_total", Help: "Link requests by action, outcome and HTTP transport (h1|h2|h3)."}, []string{"action", "outcome", "transport"})
	m.decisionSecs = prometheus.NewHistogram(prometheus.HistogramOpts{Name: "ab_edge_decision_seconds", Help: "Engine Decide() latency.", Buckets: []float64{.0005, .001, .0025, .005, .01, .025, .05, .1, .25}})
	m.collectorSecs = prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "ab_edge_collector_seconds", Help: "Collector latency.", Buckets: []float64{.0001, .0005, .001, .0025, .005, .01, .025, .05}}, []string{"collector"})
	m.collectorErrs = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "ab_edge_collector_errors_total", Help: "Collector errors/timeouts."}, []string{"collector"})
	m.signalHits = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "ab_signal_hits_total", Help: "Decisions in which a signal contributed points, by catalogue layer, signal and decision phase."}, []string{"layer", "signal", "phase"})
	m.phaseSecs = prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "ab_edge_phase_decision_seconds", Help: "Engine Decide() latency by decision phase.", Buckets: []float64{.0005, .001, .0025, .005, .01, .025, .05, .1, .25}}, []string{"phase"})
	m.decisions = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "ab_decisions_total", Help: "Engine decisions by phase, action and protection mode."}, []string{"phase", "action", "mode"})
	m.eventsDropped = prometheus.NewCounter(prometheus.CounterOpts{Name: "ab_events_dropped_total", Help: "Decision events dropped (queue full or NATS down)."})
	m.tarpitActive = prometheus.NewGauge(prometheus.GaugeOpts{Name: "ab_tarpit_active", Help: "Connections currently tarpitted."})
	m.cacheHits = prometheus.NewCounter(prometheus.CounterOpts{Name: "ab_edge_link_cache_hits_total", Help: "Link cache hits."})
	m.cacheMisses = prometheus.NewCounter(prometheus.CounterOpts{Name: "ab_edge_link_cache_misses_total", Help: "Link cache misses."})
	m.challengeCount = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "ab_edge_challenge_verify_total", Help: "Challenge verify results."}, []string{"result"})
	m.sensorPages = prometheus.NewCounter(prometheus.CounterOpts{Name: "ab_sensor_pages_total", Help: "Sensor pages served."})
	m.sensorCollect = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "ab_sensor_collect_total", Help: "Sensor collect/nojs results."}, []string{"result"})
	m.sensorCollectSecs = prometheus.NewHistogram(prometheus.HistogramOpts{Name: "ab_sensor_collect_seconds", Help: "Server-side sensor collect handling time.", Buckets: []float64{.001, .0025, .005, .01, .025, .05, .1, .25}})
	m.sensorRoundtrip = prometheus.NewHistogram(prometheus.HistogramOpts{Name: "ab_sensor_roundtrip_seconds", Help: "Sensor page served to collect received.", Buckets: []float64{.05, .1, .15, .25, .35, .5, .75, 1, 2, 5, 15, 60}})
	m.stunRequests = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "ab_stun_requests_total", Help: "STUN datagrams by result."}, []string{"result"})
	m.flagWritten = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "ab_ip_flags_written_total", Help: "IP flags written by kind (direct = datacenter, shared = corroborated)."}, []string{"kind"})
	m.flagSkipped = prometheus.NewCounter(prometheus.CounterOpts{Name: "ab_ip_flags_skipped_total", Help: "IP flags not written (mobile/CGNAT address or not yet corroborated)."})
	m.sensorPerf = prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "ab_sensor_client_ms", Help: "Client-reported sensor timings in ms by stage (boot, enc, probe name).", Buckets: []float64{5, 10, 25, 50, 100, 150, 250, 400, 600, 1000, 2500, 5000}}, []string{"stage"})
	m.powIssued = prometheus.NewCounter(prometheus.CounterOpts{Name: "ab_pow_issued_total", Help: "PoW tickets issued."})
	m.powVerifySecs = prometheus.NewHistogram(prometheus.HistogramOpts{Name: "ab_pow_verify_seconds", Help: "Server-side PoW verify handling time (ticket check + hash + decision).", Buckets: []float64{.0005, .001, .0025, .005, .01, .025, .05, .1, .25}})
	m.powResult = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "ab_pow_result_total", Help: "PoW verify results (pass, puzzle, decoy, failed, replay, expired, bad_ticket, bad_request, too_large, ...)."}, []string{"result"})
	m.puzzleIssued = prometheus.NewCounter(prometheus.CounterOpts{Name: "ab_puzzle_issued_total", Help: "Puzzles issued."})
	m.puzzleResult = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "ab_puzzle_result_total", Help: "Puzzle verify results."}, []string{"result"})
	m.keyStatus = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "ab_key_status_total", Help: "Device-key proofs by status (ok, invalid, absent)."}, []string{"status"})
	m.honeypot = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "ab_honeypot_hits_total", Help: "Honeypot anchor hits by result (hit, exempt, stale, invalid)."}, []string{"result"})
	m.trapFlags = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "ab_trap_flags_written_total", Help: "Honeypot/canary flags by kind (device, key, ip, ip_skipped)."}, []string{"kind"})
	m.canaryHits = prometheus.NewCounter(prometheus.CounterOpts{Name: "ab_canary_hits_total", Help: "Canary link hits that were decided as a bot."})
	m.decoyPages = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "ab_decoy_pages_total", Help: "Generated decoy pages served by template."}, []string{"template"})
	m.cidIssued = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "ab_cid_issued_total", Help: "Click ids attached to destination redirects (result ok|error: ab:cid record write)."}, []string{"result"})
	m.beacon = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "ab_beacon_total", Help: "Beacon collect results (ok, bad_request, bad_cid, too_large, rate_limited, no_record, origin_mismatch, replay, error)."}, []string{"result"})
	m.beaconRisk = prometheus.NewHistogram(prometheus.HistogramOpts{Name: "ab_beacon_risk", Help: "Behaviour-only risk of accepted beacons.", Buckets: []float64{2, 5, 10, 20, 35, 50, 70, 90}})
	m.pixel = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "ab_pixel_total", Help: "Conversion pixel results (ok, bad_cid, no_record, rate_limited, dropped)."}, []string{"result"})
	m.patResult = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "ab_pat_total", Help: "Private Access Token route results (challenged, valid, invalid, bad_ticket, error)."}, []string{"result"})
	m.escalated = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "ab_escalated_total", Help: "Sensor-phase ALLOW decisions turned into CHALLENGE by the escalation floor, by signal."}, []string{"signal"})
	m.modelLoadErrors = prometheus.NewCounter(prometheus.CounterOpts{Name: "ab_model_load_errors_total", Help: "ML model loads refused (missing file, bad hash, unparsable); the previous model stays active."})
	m.modelLoads = prometheus.NewCounter(prometheus.CounterOpts{Name: "ab_model_loads_total", Help: "ML models loaded and swapped in."})
	m.modelInfo = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "ab_model_active_info", Help: "1 for the model version currently loaded."}, []string{"version"})
	m.modelPredicts = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "ab_model_decisions_total", Help: "Decisions by ML model mode (shadow|active) in which a model adjustment was computed."}, []string{"mode"})
	m.acmeCerts = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "ab_acme_certs_total", Help: "On-demand TLS certificate events by result (obtained, renewed, failed, refused, rate_limited)."}, []string{"result"})
	m.acmeCacheHits = prometheus.NewCounter(prometheus.CounterOpts{Name: "ab_acme_cache_hits_total", Help: "TLS handshakes for custom domains served from the certificate cache or Redis storage without issuing."})
	m.captchaVerify = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "ab_captcha_verify_total", Help: "External CAPTCHA verifications by provider and result (solved, failed, error, bad_ticket, bad_request, ...)."}, []string{"provider", "result"})
	m.captchaSecs = prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "ab_captcha_verify_seconds", Help: "Captcha verify handling time including the provider siteverify call.", Buckets: []float64{.01, .05, .1, .25, .5, 1, 2, 3.5}}, []string{"provider"})
	m.captchaFallback = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "ab_captcha_fallback_total", Help: "Captcha links served another challenge (reason no_provider: the org has no usable provider, behaves as pow)."}, []string{"reason"})
	m.Reg.MustRegister(m.captchaVerify, m.captchaSecs, m.captchaFallback)
	m.Reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	m.Reg.MustRegister(m.acmeCerts, m.acmeCacheHits)
	m.Reg.MustRegister(m.honeypot, m.trapFlags, m.canaryHits, m.decoyPages, m.cidIssued, m.beacon, m.beaconRisk, m.pixel, m.patResult, m.escalated,
		m.modelLoadErrors, m.modelLoads, m.modelInfo, m.modelPredicts)
	m.Reg.MustRegister(m.powIssued, m.powVerifySecs, m.powResult, m.puzzleIssued, m.puzzleResult, m.keyStatus)
	m.Reg.MustRegister(m.flagWritten, m.flagSkipped, m.sensorPerf)
	m.Reg.MustRegister(m.sensorPages, m.sensorCollect, m.sensorCollectSecs, m.sensorRoundtrip, m.stunRequests)
	m.Reg.MustRegister(m.requests, m.decisionSecs, m.collectorSecs, m.collectorErrs, m.signalHits, m.decisions, m.phaseSecs,
		m.eventsDropped, m.tarpitActive, m.cacheHits, m.cacheMisses, m.challengeCount)
	return m
}

// CollectorDone implements engine.Observer.
func (m *Metrics) CollectorDone(name string, d time.Duration, err error) {
	m.collectorSecs.WithLabelValues(name).Observe(d.Seconds())
	if err != nil {
		m.collectorErrs.WithLabelValues(name).Inc()
	}
}

// Request implements stun.Stats.
func (m *Metrics) Request(result string) { m.stunRequests.WithLabelValues(result).Inc() }

// ObserveCache records a link-cache lookup.
func (m *Metrics) ObserveCache(hit bool) {
	if hit {
		m.cacheHits.Inc()
	} else {
		m.cacheMisses.Inc()
	}
}

// EventDropped counts a dropped event.
func (m *Metrics) EventDropped() { m.eventsDropped.Inc() }

// Handler serves /metrics.
func (m *Metrics) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(m.Reg, promhttp.HandlerOpts{}))
	return mux
}

// SignalHit implements engine.Observer. ab_signal_hits_total is recorded per decision by ObserveDecision
// (it needs the layer and phase, which the observer callback does not carry).
func (m *Metrics) SignalHit(string) {}

// UnknownSignal implements engine.Observer.
func (m *Metrics) UnknownSignal(string) {}

// ModelLoadError counts a refused model load (registry.Config.OnError).
func (m *Metrics) ModelLoadError(error) { m.modelLoadErrors.Inc() }

// ModelLoaded records a swapped-in model (registry.Config.OnLoad).
func (m *Metrics) ModelLoaded(version string) {
	m.modelLoads.Inc()
	m.modelInfo.Reset()
	m.modelInfo.WithLabelValues(version).Set(1)
}

// observeRequest counts one finished request by action, outcome and HTTP transport.
func (m *Metrics) observeRequest(action, outcome string, rc *signal.RequestContext) {
	tr := "h1"
	if rc != nil && rc.Transport != "" {
		tr = rc.Transport
	}
	m.requests.WithLabelValues(action, outcome, tr).Inc()
}

// ACMEResult counts an on-demand TLS certificate event (acme.Options.OnResult).
func (m *Metrics) ACMEResult(result string) { m.acmeCerts.WithLabelValues(result).Inc() }

// ACMECacheHit counts a custom-domain handshake served without issuing (acme.Options.OnCacheHit).
func (m *Metrics) ACMECacheHit() { m.acmeCacheHits.Inc() }

// registerVariants exposes the sensor variants the edge actually serves (item 22 of the M3 fix list): when the manifest promises variants but
// their files are unreadable, the edge falls back to the single bundle and only these gauges (and /readyz "sensorVariants") show it.
// Safe to call once per Metrics; a second registration on the same registry is ignored.
func (m *Metrics) registerVariants(b *bundleStore) {
	loaded := prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "ab_sensor_variants_loaded", Help: "Polymorphic sensor variants currently served (0 = single bundle: polymorphism lost if promised > 0)."},
		func() float64 { l, _ := b.variantCounts(); return float64(l) })
	promised := prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "ab_sensor_variants_promised", Help: "Sensor variants listed by the manifest; compare with ab_sensor_variants_loaded."},
		func() float64 { _, p := b.variantCounts(); return float64(p) })
	_ = m.Reg.Register(loaded)
	_ = m.Reg.Register(promised)
}
