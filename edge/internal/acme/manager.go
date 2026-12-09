// Package acme implements on-demand TLS for verified custom domains (architecture 17.2): a CertMagic
// configuration whose storage is Redis (shared by all edge replicas), a decision function that only allows
// verified domains, per-process rate limiting with per-host exponential backoff, certificate selection by SNI
// between the static certificate and CertMagic, an HTTP-01 handler, and a status record per host
// (ab:acme:status:{host}) that the API exposes as the domain's "tls" field.
package acme

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"antibot/internal/contract"
)

// NextProtos is the ALPN list of the HTTPS listeners: it must include acme-tls/1 for TLS-ALPN-01.
var NextProtos = []string{"h2", "http/1.1", "acme-tls/1"}

const acmeTLSProto = "acme-tls/1"

// Results reported through Options.OnResult (metric ab_acme_certs_total{result}).
const (
	ResultObtained    = "obtained"
	ResultRenewed     = "renewed"
	ResultFailed      = "failed"
	ResultRefused     = "refused"
	ResultRateLimited = "rate_limited"
)

// Options configures a Manager.
type Options struct {
	Redis redis.UniversalClient
	// Static is the certificate for default hosts and SNI-less clients (may be nil in ACME-only deployments).
	Static       *tls.Certificate
	DefaultHosts []string
	CA           string // directory URL; "" = Let's Encrypt production
	CARoot       string // PEM file trusted for the CA's API (Pebble)
	Email        string
	Agreed       bool
	RatePerMin   int
	StorageKeys  [][]byte
	// HTTPPort / HTTPSPort are the ports of the edge's own HTTP and HTTPS listeners; CertMagic answers
	// HTTP-01 / TLS-ALPN-01 through them instead of binding its own sockets.
	HTTPPort, HTTPSPort int
	// RedirectPort is the public HTTPS port used by the HTTP->HTTPS redirect ("" = 443).
	RedirectPort string
	// BackoffBase and BackoffMax bound the per-host exponential backoff after a failed issuance (default 30 s .. 1 h).
	BackoffBase, BackoffMax time.Duration
	Log                     *slog.Logger
	OnResult                func(result string) // optional
	OnCacheHit              func()              // optional: a handshake served without issuing
	Now                     func() time.Time
}

// Manager serves certificates for the HTTPS listeners.
type Manager struct {
	opt     Options
	rdb     redis.UniversalClient
	store   *RedisStorage
	cfg     *certmagic.Config
	issuer  *certmagic.ACMEIssuer
	cache   *certmagic.Cache
	log     *slog.Logger
	defs    map[string]struct{}
	leaf    *x509.Certificate
	obtains atomic.Int64

	mu       sync.Mutex
	tokens   float64
	lastFill time.Time
	fails    map[string]*failState
	neg      map[string]time.Time // hosts recently found unverified -> until
}

type failState struct {
	n     int
	until time.Time
}

// refusal is returned by the decision function; handshakes that hit it fall back to the static certificate.
type refusal struct{ reason string }

func (r *refusal) Error() string { return "acme: refused: " + r.reason }

// New builds a Manager. It does not contact the CA until a handshake needs a certificate.
func New(opt Options) (*Manager, error) {
	if opt.Redis == nil {
		return nil, errors.New("acme: Redis is required")
	}
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.RatePerMin <= 0 {
		opt.RatePerMin = 10
	}
	if opt.BackoffBase <= 0 {
		opt.BackoffBase = 30 * time.Second
	}
	if opt.BackoffMax <= 0 {
		opt.BackoffMax = time.Hour
	}
	store, err := NewRedisStorage(opt.Redis, opt.StorageKeys)
	if err != nil {
		return nil, err
	}
	m := &Manager{opt: opt, rdb: opt.Redis, store: store, log: opt.Log,
		defs: map[string]struct{}{}, fails: map[string]*failState{}, neg: map[string]time.Time{},
		tokens: float64(opt.RatePerMin), lastFill: opt.Now()}
	for _, h := range opt.DefaultHosts {
		m.defs[strings.ToLower(strings.TrimSpace(h))] = struct{}{}
	}
	if opt.Static != nil {
		m.leaf = opt.Static.Leaf
		if m.leaf == nil && len(opt.Static.Certificate) > 0 {
			m.leaf, _ = x509.ParseCertificate(opt.Static.Certificate[0])
		}
	}

	m.cache = certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) { return m.cfg, nil },
		Logger:           zap.NewNop(),
	})
	m.cfg = certmagic.New(m.cache, certmagic.Config{
		Storage:  store,
		Logger:   zap.NewNop(),
		OnDemand: &certmagic.OnDemandConfig{DecisionFunc: m.decide},
		OnEvent:  m.onEvent,
	})
	tmpl := certmagic.ACMEIssuer{
		CA: opt.CA, Email: opt.Email, Agreed: opt.Agreed,
		AltHTTPPort: opt.HTTPPort, AltTLSALPNPort: opt.HTTPSPort, Logger: zap.NewNop(),
	}
	if opt.CA == "" {
		tmpl.CA = certmagic.LetsEncryptProductionCA
	}
	if opt.CARoot != "" {
		pemBytes, rerr := os.ReadFile(opt.CARoot)
		if rerr != nil {
			return nil, fmt.Errorf("acme: read AB_ACME_CA_ROOT: %w", rerr)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, errors.New("acme: AB_ACME_CA_ROOT contains no certificate")
		}
		tmpl.TrustedRoots = pool
	}
	m.issuer = certmagic.NewACMEIssuer(m.cfg, tmpl)
	m.cfg.Issuers = []certmagic.Issuer{noRetryIssuer{m.issuer}}
	return m, nil
}

// noRetryIssuer turns every issuance error into certmagic.ErrNoRetry. CertMagic would otherwise retry a failed
// order with its own schedule (1 min and up) for as long as the handshake context lives, holding the client's
// handshake open and bypassing the per-host backoff; here a failure ends the attempt, and the backoff in
// Manager.decide decides when the next one may start.
type noRetryIssuer struct{ *certmagic.ACMEIssuer }

func (n noRetryIssuer) Issue(ctx context.Context, csr *x509.CertificateRequest) (*certmagic.IssuedCertificate, error) {
	c, err := n.ACMEIssuer.Issue(ctx, csr)
	if err != nil {
		var nr certmagic.ErrNoRetry
		if !errors.As(err, &nr) {
			err = certmagic.ErrNoRetry{Err: err}
		}
	}
	return c, err
}

// Close stops the background certificate maintenance.
func (m *Manager) Close() { m.cache.Stop() }

// Storage exposes the Redis storage (tests, tooling).
func (m *Manager) Storage() *RedisStorage { return m.store }

// normHost lowercases an SNI/Host value, stripping a port and trailing dot.
func normHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.TrimSuffix(strings.Trim(h, "[]"), ".")
}

func isIPLiteral(h string) bool {
	if i := strings.IndexByte(h, '%'); i >= 0 {
		h = h[:i]
	}
	return net.ParseIP(h) != nil
}

// staticCovers reports whether the static certificate (or a default host) already serves host.
func (m *Manager) staticCovers(host string) bool {
	if _, ok := m.defs[host]; ok {
		return true
	}
	return m.leaf != nil && m.leaf.VerifyHostname(host) == nil
}

// GetCertificate selects the certificate by SNI: the static one for default hosts, SNI-less clients, IP
// literals and refused names; CertMagic (cached, loaded from Redis storage, or issued) for verified domains
// and for TLS-ALPN-01 validation handshakes. The HTTP/3 listener uses the same function.
func (m *Manager) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	host := normHost(hello.ServerName)
	alpn := len(hello.SupportedProtos) == 1 && hello.SupportedProtos[0] == acmeTLSProto
	if !alpn && (host == "" || isIPLiteral(host) || m.staticCovers(host)) {
		return m.static()
	}
	if alpn && host == "" {
		return nil, errors.New("acme: tls-alpn-01 handshake without SNI")
	}
	before := m.obtains.Load()
	ctx := hello.Context()
	if ctx == nil { // hand-built ClientHelloInfo (tests)
		ctx = context.Background()
	}
	cert, err := m.cfg.GetCertificateWithContext(ctx, hello)
	if err == nil {
		if !alpn && m.obtains.Load() == before && m.opt.OnCacheHit != nil {
			m.opt.OnCacheHit()
		}
		return cert, nil
	}
	var ref *refusal
	if errors.As(err, &ref) {
		m.result(ResultRefused)
	}
	if !alpn {
		if st, serr := m.static(); serr == nil {
			return st, nil
		}
	}
	return nil, err
}

func (m *Manager) static() (*tls.Certificate, error) {
	if m.opt.Static == nil {
		return nil, errors.New("acme: no static certificate configured")
	}
	return m.opt.Static, nil
}

func (m *Manager) result(r string) {
	if m.opt.OnResult != nil {
		m.opt.OnResult(r)
	}
}

// decide is the CertMagic DecisionFunc: verified custom domains only, outside any backoff window.
func (m *Manager) decide(ctx context.Context, name string) error {
	host := normHost(name)
	if isIPLiteral(host) {
		return &refusal{"ip literal"}
	}
	if m.staticCovers(host) {
		return &refusal{"platform or static-certificate host"}
	}
	now := m.opt.Now()
	m.mu.Lock()
	if f := m.fails[host]; f != nil && now.Before(f.until) {
		m.mu.Unlock()
		return &refusal{"backoff after failed issuance until " + f.until.UTC().Format(time.RFC3339)}
	}
	if until, ok := m.neg[host]; ok && now.Before(until) {
		m.mu.Unlock()
		return &refusal{"domain not verified"}
	}
	m.mu.Unlock()

	rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	raw, err := m.rdb.Get(rctx, contract.DomainKey(host)).Bytes()
	if err != nil && !errors.Is(err, redis.Nil) {
		return fmt.Errorf("acme: domain lookup: %w", err)
	}
	var d contract.DomainConfig
	if err == nil && json.Unmarshal(raw, &d) == nil && d.Verified {
		return nil
	}
	m.mu.Lock()
	if len(m.neg) > 10000 {
		m.neg = map[string]time.Time{}
	}
	m.neg[host] = now.Add(5 * time.Second)
	m.mu.Unlock()
	return &refusal{"domain not verified"}
}

// takeToken implements the per-process issuance rate limit (AB_ACME_RATE_PER_MIN).
func (m *Manager) takeToken() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.opt.Now()
	rate := float64(m.opt.RatePerMin)
	m.tokens = min(rate, m.tokens+now.Sub(m.lastFill).Seconds()*rate/60)
	m.lastFill = now
	if m.tokens < 1 {
		return false
	}
	m.tokens--
	return true
}

// onEvent turns CertMagic lifecycle events into rate limiting, backoff, status records and metrics.
func (m *Manager) onEvent(ctx context.Context, event string, data map[string]any) error {
	name, _ := data["identifier"].(string)
	host := normHost(name)
	renewal, _ := data["renewal"].(bool)
	switch event {
	case "cert_obtaining":
		if !renewal && !m.takeToken() {
			m.result(ResultRateLimited)
			m.setStatus(host, StatePending, nil, "rate limited: AB_ACME_RATE_PER_MIN exceeded", true)
			return errors.New("acme: issuance rate limit exceeded")
		}
		m.obtains.Add(1)
		if !renewal {
			m.setStatus(host, StatePending, nil, "", false)
		}
	case "cert_obtained":
		m.mu.Lock()
		delete(m.fails, host)
		m.mu.Unlock()
		var notAfter *time.Time
		if p, _ := data["certificate_path"].(string); p != "" {
			notAfter = m.certNotAfter(ctx, p)
		}
		m.setStatus(host, StateValid, notAfter, "", false)
		if renewal {
			m.result(ResultRenewed)
		} else {
			m.result(ResultObtained)
		}
		m.log.Info("acme certificate issued", "host", host, "renewal", renewal)
	case "cert_failed":
		msg := "issuance failed"
		if e, ok := data["error"].(error); ok && e != nil {
			msg = e.Error()
		}
		until := m.recordFailure(host)
		m.setStatus(host, StateFailed, nil, msg, true)
		m.result(ResultFailed)
		m.log.Warn("acme issuance failed", "host", host, "renewal", renewal, "retry_after", until.UTC().Format(time.RFC3339), "err", truncate(msg, 300))
	}
	return nil
}

func (m *Manager) recordFailure(host string) time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	f := m.fails[host]
	if f == nil {
		f = &failState{}
		m.fails[host] = f
	}
	f.n++
	d := m.opt.BackoffBase
	for i := 1; i < f.n && d < m.opt.BackoffMax; i++ {
		d *= 2
	}
	d = min(d, m.opt.BackoffMax)
	f.until = m.opt.Now().Add(d)
	return f.until
}

// FailureCount returns the consecutive failed issuances recorded for host in this process (tests, diagnostics).
func (m *Manager) FailureCount(host string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if f := m.fails[normHost(host)]; f != nil {
		return f.n
	}
	return 0
}

func (m *Manager) certNotAfter(ctx context.Context, path string) *time.Time {
	c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	b, err := m.store.Load(c, path)
	if err != nil {
		return nil
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil
	}
	crt, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil
	}
	t := crt.NotAfter.UTC()
	return &t
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// HTTPHandler wraps next (the edge's plain-HTTP handler): ACME HTTP-01 challenge requests are answered
// (including challenges started by other replicas, through shared storage); requests for custom domains are
// redirected to HTTPS; everything else (default hosts, IP literals) goes to next unchanged.
func (m *Manager) HTTPHandler(next http.Handler) http.Handler {
	redirect := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := normHost(r.Host)
		if host == "" || isIPLiteral(host) || m.staticCovers(host) {
			next.ServeHTTP(w, r)
			return
		}
		target := url.URL{Scheme: "https", Host: host, Path: r.URL.Path, RawQuery: r.URL.RawQuery}
		if p := m.opt.RedirectPort; p != "" && p != "443" {
			target.Host = net.JoinHostPort(host, p)
		}
		http.Redirect(w, r, target.String(), http.StatusPermanentRedirect)
	})
	return m.issuer.HTTPChallengeHandler(redirect)
}
