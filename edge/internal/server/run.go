package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"

	"antibot/decision/engine"
	"antibot/decision/model/registry"
	"antibot/decision/signal"
	"antibot/edge/internal/capture/syn"
	"antibot/edge/internal/config"
	"antibot/edge/internal/events"
	"antibot/edge/internal/stun"
	"antibot/edge/internal/telemetry"
	"antibot/edge/internal/transport"
	"antibot/edge/internal/wire"
)

// Run builds the edge from cfg and serves until ctx is cancelled, then shuts
// down gracefully (draining HTTP, flushing events).

func Run(ctx context.Context, cfg *config.Config, log *slog.Logger) error {
	for _, w := range cfg.Warnings {
		log.Warn(w)
	}
	if cfg.FPHashKeyDerived {
		log.Warn("AB_FP_HASH_KEY not set: device-hash key derived from AB_TOKEN_KEY")
	}
	opt, err := redis.ParseURL(cfg.RedisURL)
	if err != nil {
		return fmt.Errorf("parse AB_REDIS_URL: %w", err)
	}
	rdb := redis.NewClient(opt)
	defer rdb.Close()

	metrics := NewMetrics()
	tel, err := telemetry.Init(telemetry.FromEnv(os.Getenv), log) // off unless OTEL_EXPORTER_OTLP_ENDPOINT is set
	if err != nil {
		log.Warn("tracing disabled", "err", err.Error())
		tel = telemetry.Disabled()
	}
	defer func() {
		tctx, tcancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer tcancel()
		_ = tel.Shutdown(tctx)
	}()
	wl := config.NewWhitelist(rdb, config.WhitelistOptions{Log: log})
	store := config.NewStore(rdb, config.StoreOptions{
		DefaultHosts: cfg.DefaultHosts, Log: log, OnCache: metrics.ObserveCache, OnWhitelist: wl.NotifyOrg,
	})
	pub, err := events.NewPublisher(events.Options{URL: cfg.NATSURL, Log: log, OnDrop: metrics.EventDropped, Traceparent: tel.Traceparent})
	if err != nil {
		return fmt.Errorf("events: %w", err)
	}

	poolRT := startPool(ctx, cfg, rdb, pub, log)
	defer poolRT.Close()

	wired, err := wire.Build(ctx, wire.Deps{Redis: rdb, DataDir: cfg.DataDir, Log: log, Download: true,
		BotAuthTrusted: cfg.BotAuthTrusted, BotAuthNoFetch: !cfg.BotAuthFetch, Pool: poolRT.Collector})
	if err != nil {
		return fmt.Errorf("wire: %w", err)
	}
	defer wired.Close()
	reg := signal.NewRegistry()
	// ML model registry (architecture 16.5): the engine reads the active model through it; a bad model is refused
	// (ab_model_load_errors_total) and the previous one stays. Reloads come from model.changed on ab:config:events.
	models := registry.New(registry.Config{
		Dir: cfg.ModelDir, Redis: rdb, Logger: log, OnError: metrics.ModelLoadError, OnLoad: metrics.ModelLoaded,
	})
	eng, err := engine.NewWithOptions(engine.Config{
		CollectorTimeout: cfg.CollectorTimeout, SensorCollectorTimeout: cfg.SensorTimeout, Registry: reg, Whitelist: wl, Version: "edge-m3",
		Model: models,
	}, wired.Enricher, []engine.Option{engine.WithObserver(metrics), engine.WithSpanObserver(tel.SpanObserver())}, wired.Collectors...)
	if err != nil {
		return fmt.Errorf("engine: %w", err)
	}
	// AB_ESCALATE_ON names signals of the registry: an unknown ID is a configuration error, never silently ignored.
	if err := cfg.ValidateEscalateOn(func(id string) bool { _, ok := reg.Lookup(id); return ok }); err != nil {
		return err
	}

	var synSrc transport.SYNSource
	if cfg.TCPFPEnabled {
		sc, serr := syn.ConfigFromEnv(os.Getenv)
		if serr != nil {
			log.Warn("tcp fingerprinting disabled", "err", serr.Error())
		} else {
			sc.Enabled, sc.Logger = true, log
			if os.Getenv("AB_TCP_FP_PORT") == "" {
				if _, ps, perr := net.SplitHostPort(cfg.HTTPSAddr); perr == nil {
					if n, aerr := strconv.ParseUint(ps, 10, 16); aerr == nil && n > 0 {
						sc.Port = uint16(n)
					}
				}
			}
			if c, cerr := syn.New(sc); cerr != nil {
				log.Warn("tcp fingerprinting unavailable", "err", cerr.Error())
			} else {
				defer c.Close()
				synSrc = c
			}
		}
	}

	connLookup := func(c context.Context) (ConnSource, bool) {
		if ci, ok := transport.FromContext(c); ok {
			return ci, true
		}
		return h3ConnFromContext(c)
	}
	h := NewHandler(Options{
		Config: cfg, Engine: tel.Engine(eng), Enricher: wired.Enricher, Links: store, Redis: rdb,
		Events: pub, Metrics: metrics, Log: log, ConnLookup: connLookup, Observer: wired.Observer,
		KeyObserver: wired.KeyObserver, NavRecorder: wired.Nav, Whitelist: wl, ModelMode: models.ModeFor, Pool: poolRT.Observer,
	})

	bg, cancelBG := context.WithCancel(ctx)
	defer cancelBG()
	if cfg.STUNAddr != "" {
		ss, serr := stun.Listen(cfg.STUNAddr, stun.Options{Stats: metrics})
		if serr != nil {
			log.Warn("STUN responder disabled", "err", serr.Error())
			h.SetSTUNURL("")
		} else {
			defer ss.Close()
			log.Info("listening", "server", "stun", "addr", ss.Addr().String(), "advertised", cfg.STUNURL())
			go func() { _ = ss.Serve(bg) }()
		}
	}
	go store.Run(bg)
	go wl.Run(bg)
	go models.Run(bg)

	var servers []*http.Server
	var tsrv *transport.Server
	var h3srv *HTTP3
	errc := make(chan error, 3)
	serve := func(name, addr string, hd http.Handler) error {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("listen %s: %w", name, err)
		}
		srv := &http.Server{
			Handler: hd, ReadHeaderTimeout: readHeaderTimeout, ReadTimeout: readTimeout, IdleTimeout: idleTimeout,
			MaxHeaderBytes: maxHeaderBytes,
			ErrorLog:       slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		}
		servers = append(servers, srv)
		log.Info("listening", "server", name, "addr", ln.Addr().String())
		go func() {
			if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
				errc <- fmt.Errorf("%s: %w", name, err)
			}
		}()
		return nil
	}
	tlsConf, wrapHTTP, closeTLS, err := buildTLS(cfg, rdb, log, metrics)
	if err != nil {
		return err
	}
	defer closeTLS()
	if tlsConf != nil {
		ln, err := net.Listen("tcp", cfg.HTTPSAddr)
		if err != nil {
			return fmt.Errorf("listen https: %w", err)
		}
		httpsHandler := withHSTS(h, cfg.HSTS)
		if cfg.HTTP3.Enabled {
			httpsHandler = withAltSvc(h, altPortFor(cfg.HTTP3, ln.Addr().String()))
		}
		tsrv = transport.NewServer(transport.ServerConfig{
			Handler: tel.Middleware(httpsHandler), SYNSource: synSrc, Logger: log, RTTEnabled: cfg.RTTEnabled, TLSConfig: tlsConf,
			ReadHeaderTimeout: readHeaderTimeout, ReadTimeout: readTimeout, IdleTimeout: idleTimeout, MaxHeaderBytes: maxHeaderBytes,
		})
		if cfg.HTTP3.Enabled {
			if h3s, h3err := StartHTTP3(ln.Addr().String(), tlsConf, tel.Middleware(withHSTS(h, cfg.HSTS)), log, errc, !cfg.HTTP3.NoQUICCapture); h3err != nil {
				log.Warn("HTTP/3 disabled", "err", h3err.Error())
			} else {
				h3srv = h3s
				log.Info("listening", "server", "http3", "addr", h3s.Addr().String())
			}
		}
		log.Info("listening", "server", "https", "addr", ln.Addr().String(), "tcpfp", synSrc != nil)
		go func() {
			if err := tsrv.Serve(ln); !errors.Is(err, transport.ErrServerClosed) {
				errc <- fmt.Errorf("https: %w", err)
			}
		}()
	} else {
		log.Warn("AB_EDGE_TLS_CERT/KEY not set and AB_ACME_ENABLED=0: HTTPS listener disabled")
	}
	if err := serve("http", cfg.HTTPAddr, wrapHTTP(tel.Middleware(h))); err != nil {
		return err
	}
	if err := serve("metrics", cfg.MetricsAddr, metrics.Handler()); err != nil {
		return err
	}

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errc:
	}
	log.Info("shutting down")
	h.Close() // ends tarpits so Shutdown is not held up
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if h3srv != nil {
		_ = h3srv.Shutdown(sctx)
	}
	if tsrv != nil {
		_ = tsrv.Shutdown(sctx)
	}
	for _, s := range servers {
		_ = s.Shutdown(sctx)
	}
	if err := pub.Close(sctx); err != nil {
		log.Warn("events flush incomplete", "err", err.Error())
	}
	return runErr
}
