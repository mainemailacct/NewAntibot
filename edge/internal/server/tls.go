package server

import (
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"

	"github.com/redis/go-redis/v9"

	"antibot/edge/internal/acme"
	"antibot/edge/internal/config"
)

// buildTLS returns the TLS configuration of the HTTPS listener (nil when neither a static certificate nor
// ACME is configured), a wrapper for the plain-HTTP handler (ACME HTTP-01 + HTTPS redirect for custom
// domains; identity without ACME) and a cleanup function.
//
// With AB_ACME_ENABLED=1 certificate selection goes through acme.Manager.GetCertificate (static certificate
// for default hosts and SNI-less clients, CertMagic for verified custom domains); the HTTP/3 listener must
// use the same GetCertificate (tls.Config.GetCertificate of the returned config).
func buildTLS(cfg *config.Config, rdb redis.UniversalClient, log *slog.Logger, m *Metrics) (*tls.Config, func(http.Handler) http.Handler, func(), error) {
	identity := func(h http.Handler) http.Handler { return h }
	var static *tls.Certificate
	if cfg.TLSCert != "" {
		c, err := tls.LoadX509KeyPair(cfg.TLSCert, cfg.TLSKey)
		if err != nil {
			return nil, identity, func() {}, fmt.Errorf("load TLS keypair: %w", err)
		}
		static = &c
	}
	if !cfg.ACME.Enabled {
		if static == nil {
			return nil, identity, func() {}, nil
		}
		return &tls.Config{Certificates: []tls.Certificate{*static}, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}},
			identity, func() {}, nil
	}
	mgr, err := acme.New(acme.Options{
		Redis: rdb, Static: static, DefaultHosts: cfg.DefaultHosts,
		CA: cfg.ACME.CA, CARoot: cfg.ACME.CARoot, Email: cfg.ACME.Email, Agreed: cfg.ACME.Agree,
		RatePerMin: cfg.ACME.RatePerMin, StorageKeys: cfg.ACME.StorageKeys,
		HTTPPort: addrPort(cfg.HTTPAddr), HTTPSPort: addrPort(cfg.HTTPSAddr), RedirectPort: cfg.ACME.HTTPSPort,
		Log: log, OnResult: m.ACMEResult, OnCacheHit: m.ACMECacheHit,
	})
	if err != nil {
		return nil, identity, func() {}, fmt.Errorf("acme: %w", err)
	}
	ca := cfg.ACME.CA
	if ca == "" {
		ca = "letsencrypt-production"
	}
	log.Info("on-demand TLS enabled", "ca", ca, "ratePerMin", cfg.ACME.RatePerMin)
	return &tls.Config{GetCertificate: mgr.GetCertificate, MinVersion: tls.VersionTLS12, NextProtos: acme.NextProtos},
		mgr.HTTPHandler, mgr.Close, nil
}

// addrPort extracts the numeric port of a listen address (0 when absent).
func addrPort(addr string) int {
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(p)
	return n
}
