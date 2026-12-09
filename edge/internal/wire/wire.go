// Package wire assembles the enricher and every signal collector the edge
// runs: IP intelligence (l1ip), proxy/velocity (l1proxy), TLS (l1tls), TCP
// (l1tcp), HTTP (l2http), the sensor-phase collectors of milestone 2
// (l2session, l3browser, l4device, l4history, l5consistency), the edge-local
// clearance collector and the milestone-3 collectors (l6behavior, l7challenge,
// l7keyhist, l7botauth, l8nav, l8trap).
package wire

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/redis/go-redis/v9"

	"antibot/decision/botauth"
	"antibot/decision/devhist"
	"antibot/decision/enrich"
	"antibot/decision/fingerprint/h2fp"
	"antibot/decision/fingerprint/tlsfp"
	"antibot/decision/ipintel"
	"antibot/decision/keyhist"
	"antibot/decision/signal"
	"antibot/decision/signals/l1ip"
	"antibot/decision/signals/l1proxy"
	"antibot/decision/signals/l1quic"
	"antibot/decision/signals/l1tcp"
	"antibot/decision/signals/l1tls"
	"antibot/decision/signals/l2http"
	"antibot/decision/signals/l2session"
	"antibot/decision/signals/l3browser"
	"antibot/decision/signals/l4device"
	"antibot/decision/signals/l4history"
	"antibot/decision/signals/l5consistency"
	"antibot/decision/signals/l6behavior"
	"antibot/decision/signals/l7botauth"
	"antibot/decision/signals/l7challenge"
	"antibot/decision/signals/l7keyhist"
	"antibot/decision/signals/l8nav"
	"antibot/decision/signals/l8pool"
	"antibot/decision/signals/l8trap"
)

// Deps carries everything collectors may need.
type Deps struct {
	Redis    redis.UniversalClient
	DataDir  string // AB_DATA_DIR: mmdb files, feeds, optional profile overrides
	Log      *slog.Logger
	Intel    *ipintel.Intel // optional: reuse an existing instance (tests); Build loads one when nil
	Proxy    l1proxy.Config // zero value = documented defaults
	Refresh  time.Duration  // ipintel background refresh interval (0 = 6h); negative disables
	Download bool           // allow ipintel to download feeds (AB_ENV=dev/prod real runs)

	BotAuthTrusted []string         // AB_BOTAUTH_TRUSTED: agent hosts whose valid signatures are verified agents
	BotAuthNoFetch bool             // AB_BOTAUTH_FETCH=0: read the directory cache only
	Now            func() time.Time // clock for keyhist / l8nav (tests); nil = wall clock

	Pool l8pool.Config // cross-site pool (17.3); an empty Key leaves l8pool unwired
}

// Wired is the assembled decision pipeline pieces.
type Wired struct {
	Enricher   signal.Enricher
	Collectors []signal.Collector
	Intel      *ipintel.Intel
	// Observer is the device-history adapter (devhist.Adapter); it implements
	// server.DeviceObserver and the optional server.RiskObserver.
	Observer devhist.Adapter
	// KeyObserver is the device-key history adapter (keyhist.Adapter); it implements server.KeyObserver.
	KeyObserver keyhist.Adapter
	// Nav writes the navigation state read by l8nav (server.NavRecorder).
	Nav     *l8nav.Recorder
	closers []func()
}

// Close releases background resources (ipintel refresher, mmdb files).
func (w *Wired) Close() {
	for i := len(w.closers) - 1; i >= 0; i-- {
		w.closers[i]()
	}
}

// Build constructs the enricher and all collectors. Missing data files never
// fail the build: ipintel falls back to bundled seed lists (it logs once per
// missing file) and the fingerprint profile DBs fall back to their embedded
// profiles when no override exists in DataDir.
func Build(ctx context.Context, deps Deps) (*Wired, error) {
	log := deps.Log
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	w := &Wired{}

	intel := deps.Intel
	if intel == nil {
		refresh := deps.Refresh
		if refresh == 0 {
			refresh = 6 * time.Hour
		} else if refresh < 0 {
			refresh = 0
		}
		opts := ipintel.Options{DataDir: deps.DataDir, RefreshInterval: refresh, Logger: log}
		if deps.Download {
			opts.HTTPClient = &http.Client{Timeout: 30 * time.Second}
		}
		var err error
		if intel, err = ipintel.Load(ctx, opts); err != nil {
			return nil, err
		}
		w.closers = append(w.closers, func() { _ = intel.Close() })
	}
	w.Intel = intel

	tlsDB, err := tlsfp.LoadProfileDB(deps.DataDir)
	if err != nil {
		log.Warn("tls profile override unusable, using embedded profiles", "err", err.Error())
		tlsDB = tlsfp.NewProfileDB()
	} else if deps.DataDir != "" {
		if _, serr := os.Stat(filepath.Join(deps.DataDir, tlsfp.DefaultProfileFileName)); serr == nil {
			log.Info("tls profile override loaded")
		}
	}
	h2DB, err := h2fp.LoadProfileDB(deps.DataDir)
	if err != nil {
		log.Warn("h2 profile override unusable, using embedded profiles", "err", err.Error())
		h2DB = h2fp.MustDefaultProfileDB()
	}

	quicDB, err := l1quic.LoadProfileDB(deps.DataDir)
	if err != nil {
		log.Warn("quic profile override unusable, using embedded profiles", "err", err.Error())
		quicDB = l1quic.NewProfileDB()
	}

	if deps.Redis == nil {
		return nil, errors.New("wire: redis client required")
	}
	dh := devhist.New(deps.Redis, devhist.Config{})
	w.Observer = devhist.Adapter{S: dh}

	kh := keyhist.New(deps.Redis, keyhist.Config{Now: deps.Now})
	w.KeyObserver = keyhist.Adapter{S: kh}
	w.Nav = l8nav.NewRecorder(deps.Redis)
	dir := botauth.NewDirectory(deps.Redis, botauth.DirectoryConfig{NoFetch: deps.BotAuthNoFetch})
	w.closers = append(w.closers, dir.Wait)

	w.Enricher = enrich.New(intel)
	w.Collectors = []signal.Collector{
		l1ip.New(intel, deps.Redis),
		l1proxy.New(deps.Redis, deps.Proxy),
		l1tls.New(tlsDB),
		l1quic.New(quicDB),
		l1tcp.New(),
		l2http.New(h2DB),
		l2session.New(),
		l3browser.New(),
		l4device.New(),
		l4history.New(dh, l4history.Config{}),
		l5consistency.New(tlsDB),
		NewClearanceCollector(),
		l6behavior.New(),
		l7challenge.New(),
		l7keyhist.New(kh, l7keyhist.Config{}),
		l7botauth.New(dir, l7botauth.Config{Trusted: deps.BotAuthTrusted, Now: deps.Now}),
		l8nav.New(deps.Redis, deps.Now),
		l8trap.New(deps.Redis),
	}
	if len(deps.Pool.Key) > 0 {
		w.Collectors = append(w.Collectors, l8pool.New(deps.Redis, deps.Pool))
	}
	return w, nil
}

// SignalClearance is the ID of the clearance trust signal.
const SignalClearance = "l7.token.clearance"

// ClearanceCollector lowers the risk of requests that carry a valid
// challenge clearance cookie (validated by the edge into Attrs["clearance"]).
type ClearanceCollector struct{}

// NewClearanceCollector returns the edge-local clearance collector.
func NewClearanceCollector() *ClearanceCollector { return &ClearanceCollector{} }

// Name implements signal.Collector.
func (*ClearanceCollector) Name() string { return "l7.clearance" }

// Layer implements signal.Collector.
func (*ClearanceCollector) Layer() signal.Layer { return signal.LayerChallenge }

// Defs implements signal.Collector.
func (*ClearanceCollector) Defs() []signal.Def {
	return []signal.Def{{
		ID:            SignalClearance,
		Layer:         signal.LayerChallenge,
		DefaultWeight: -3.0,
		Description:   "Valid challenge clearance cookie bound to this client",
	}}
}

// Collect implements signal.Collector.
func (*ClearanceCollector) Collect(_ context.Context, rc *signal.RequestContext) ([]signal.Signal, error) {
	if rc.Attrs["clearance"] != "valid" {
		return nil, nil
	}
	return []signal.Signal{{
		ID:         SignalClearance,
		Layer:      signal.LayerChallenge,
		Score:      1,
		Confidence: 1,
		Detail:     "valid challenge clearance cookie",
	}}, nil
}
