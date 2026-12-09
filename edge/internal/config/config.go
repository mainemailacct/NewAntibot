// Package config loads the edge environment configuration (architecture §12)
// and provides the Redis-backed link/domain cache and the global whitelist.
package config

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"antibot/decision/pat"
)

// Config is the validated edge configuration.
type Config struct {
	Env                 string // "dev" | "prod"
	IPHashKey           []byte
	TokenKey            []byte
	PrevTokenKey        []byte // AB_TOKEN_KEY_PREV: previous key during a rotation window (verify only); nil when unset
	RedisURL            string
	NATSURL             string
	DefaultHosts        []string // lowercase, no port
	PublicBaseURL       string
	DefaultDecoyURL     string
	DataDir             string
	TLSCert, TLSKey     string
	HTTPSAddr           string
	HTTPAddr            string
	MetricsAddr         string
	CollectorTimeout    time.Duration
	SensorTimeout       time.Duration // AB_DECISION_SENSOR_TIMEOUT_MS: I/O collector timeout in the sensor phase (default 50 ms)
	TrustedProxies      []netip.Prefix
	TCPFPEnabled        bool
	HTTP3               HTTP3Config // AB_HTTP3_ENABLED / AB_HTTP3_ALT_PORT (architecture 17.1)
	TarpitMax           int
	HSTS                string // AB_EDGE_HSTS: Strict-Transport-Security value on HTTPS responses ("" = off; architecture 18.5)
	DevTrustTestHeaders bool   // effective: only true when Env == "dev"
	DevDebug            bool   // effective: only true when Env == "dev"

	// Milestone 2 (architecture 15.12).
	FPHashKey  []byte // AB_FP_HASH_KEY: device-hash HMAC key
	SensorDir  string // AB_SENSOR_DIR: bundle dir with manifest.json
	STUNAddr   string // AB_EDGE_STUN_ADDR: UDP listen address, "" = STUN off
	STUNPort   int    // AB_HOST_PORT_EDGE_STUN: public UDP port advertised to the page
	RTTEnabled bool   // AB_RTT_ENABLED
	// FPHashKeyDerived is true when AB_FP_HASH_KEY was unset and the key was derived from AB_TOKEN_KEY.
	FPHashKeyDerived bool

	// Milestone 3 (architecture 16.3). Zero values mean the defaults (see PowParams).
	PowAlg             string // AB_POW_ALG: sha256 (default) | argon2id
	PowSHAMin          int    // AB_POW_SHA_BITS "min-max" (default 17-21)
	PowSHAMax          int
	PowArgonMin        int // AB_POW_ARGON_BITS "min-max" (default 3-6)
	PowArgonMax        int
	InteractiveEnabled bool // AB_INTERACTIVE_ENABLED: the puzzle after PoW (default 0)
	// BotAuthTrusted lists lowercase agent hosts whose valid Web Bot Auth signatures are verified agents (AB_BOTAUTH_TRUSTED).
	BotAuthTrusted []string
	// BotAuthFetch enables background fetching of agent key directories (AB_BOTAUTH_FETCH, default 1).
	BotAuthFetch bool

	// Milestone 3 deception, tracking and models (architecture 16.3-16.6, T-036).
	DecoyGenerated bool         // AB_DECOY_GENERATED (default 1): generated decoy pages when no decoy URL is configured
	ModelDir       string       // AB_MODEL_DIR (default ./models; /app/models in the image)
	PATIssuers     []pat.Issuer // AB_PAT_ISSUERS: Private Access Token issuers; empty = PAT route off
	// EscalateOn is AB_ESCALATE_ON (escalation floor, 16.1 step 2a); EscalateOnSet tells "unset" (the default
	// applies) from "" (explicitly disabled). Read it through EscalateFor.
	EscalateOn    []string
	EscalateOnSet bool

	// ACME is the on-demand TLS configuration (architecture 17.2, T-051).
	ACME ACMEConfig

	// Pool is the cross-site telemetry pool configuration (architecture 17.3, T-052).
	Pool PoolConfig

	// Captcha is the external CAPTCHA configuration (architecture 18.2, 18.3).
	Captcha CaptchaConfig

	// Cloaking (opt-in): when enabled, verified crawlers and link-preview bots
	// (Googlebot, Slackbot, ...) are answered with a different page than a human
	// instead of the destination. Other bots keep the link's configured bot action.
	CloakVerifiedAgents bool   // AB_CLOAK_VERIFIED_AGENTS (default 0)
	CloakHTML           string // AB_CLOAK_HTML: inline HTML served to cloaked agents ("" = the unknown-slug 404)
	CloakHTMLFile       string // AB_CLOAK_HTML_FILE: path to an HTML file read at startup (overrides AB_CLOAK_HTML when readable)

	// Warnings lists non-fatal notes produced while loading (e.g. dev hooks ignored in prod).
	Warnings []string
}

// PowParams returns the PoW algorithm and the difficulty range (leading zero
// bits) of that algorithm, applying the defaults for unset values.
func (c *Config) PowParams() (alg string, minBits, maxBits int) {
	alg = c.PowAlg
	if alg == "" {
		alg = "sha256"
	}
	if alg == "argon2id" {
		minBits, maxBits = c.PowArgonMin, c.PowArgonMax
		if minBits <= 0 {
			minBits, maxBits = 3, 6
		}
	} else {
		minBits, maxBits = c.PowSHAMin, c.PowSHAMax
		if minBits <= 0 {
			minBits, maxBits = 17, 21
		}
	}
	return alg, minBits, max(minBits, maxBits)
}

// DefaultEscalateOn is the escalation floor of strict and balanced links when AB_ESCALATE_ON is unset.
var DefaultEscalateOn = []string{"l3.auto.cdp"}

// EscalateFor returns the engine.Policy.EscalateOn list for a protection mode: always empty for
// permissive (the environment override does not apply to it), else AB_ESCALATE_ON or the default.
func (c *Config) EscalateFor(mode string) []string {
	if mode == "permissive" {
		return nil
	}
	if c.EscalateOnSet {
		return c.EscalateOn
	}
	return DefaultEscalateOn
}

// ValidateEscalateOn refuses unknown signal IDs in AB_ESCALATE_ON (known reports whether a signal ID is registered).
func (c *Config) ValidateEscalateOn(known func(id string) bool) error {
	var bad []string
	for _, id := range c.EscalateOn {
		if !known(id) {
			bad = append(bad, id)
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("AB_ESCALATE_ON: unknown signal ID(s) %s", strings.Join(bad, ", "))
	}
	return nil
}

// parseBitRange parses "min-max" or a single "n" into 1..limit.
func parseBitRange(name, v string, limit int) (lo, hi int, err error) {
	a, b, found := strings.Cut(strings.TrimSpace(v), "-")
	lo, err = strconv.Atoi(strings.TrimSpace(a))
	hi = lo
	if err == nil && found {
		hi, err = strconv.Atoi(strings.TrimSpace(b))
	}
	if err != nil || lo < 1 || hi < lo || hi > limit {
		return 0, 0, fmt.Errorf("%s must be \"min-max\" (or one number) within 1..%d", name, limit)
	}
	return lo, hi, nil
}

// IsDev reports whether AB_ENV=dev.
func (c *Config) IsDev() bool { return c.Env == "dev" }

// Load reads the configuration from the process environment. An explicitly
// empty AB_EDGE_STUN_ADDR disables STUN (unset means ":3478").
func Load() (*Config, error) { return load(os.Getenv, os.LookupEnv) }

// LoadFrom reads the configuration through getenv (used by tests); an empty
// value counts as unset.
func LoadFrom(getenv func(string) string) (*Config, error) {
	return load(getenv, func(k string) (string, bool) { v := getenv(k); return v, v != "" })
}

// STUNURL returns the "stun:<host>:<port>" URL advertised to the sensor page,
// derived from AB_PUBLIC_BASE_URL and AB_HOST_PORT_EDGE_STUN; "" when STUN is off.
func (c *Config) STUNURL() string {
	if c.STUNAddr == "" {
		return ""
	}
	u, err := url.Parse(c.PublicBaseURL)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	return "stun:" + net.JoinHostPort(u.Hostname(), strconv.Itoa(c.STUNPort))
}

func load(getenv func(string) string, lookup func(string) (string, bool)) (*Config, error) {
	var errs []error
	get := func(k, def string) string {
		if v := strings.TrimSpace(getenv(k)); v != "" {
			return v
		}
		return def
	}
	c := &Config{
		Env:             strings.ToLower(get("AB_ENV", "dev")),
		RedisURL:        get("AB_REDIS_URL", "redis://localhost:6379/0"),
		NATSURL:         get("AB_NATS_URL", "nats://localhost:4222"),
		PublicBaseURL:   get("AB_PUBLIC_BASE_URL", "https://localhost:8443"),
		DefaultDecoyURL: get("AB_DEFAULT_DECOY_URL", "https://example.com/"),
		DataDir:         get("AB_DATA_DIR", "./data"),
		TLSCert:         get("AB_EDGE_TLS_CERT", ""),
		TLSKey:          get("AB_EDGE_TLS_KEY", ""),
		HTTPSAddr:       get("AB_EDGE_HTTPS_ADDR", ":8443"),
		HTTPAddr:        get("AB_EDGE_HTTP_ADDR", ":8088"),
		MetricsAddr:     get("AB_EDGE_METRICS_ADDR", ":9100"),
	}
	if c.Env != "dev" && c.Env != "prod" {
		errs = append(errs, fmt.Errorf("AB_ENV must be dev or prod, got %q", c.Env))
	}
	if v := get("AB_IP_HASH_KEY", ""); v == "" {
		errs = append(errs, errors.New("AB_IP_HASH_KEY is required"))
	} else {
		c.IPHashKey = []byte(v)
	}
	if v := get("AB_TOKEN_KEY", ""); v == "" {
		errs = append(errs, errors.New("AB_TOKEN_KEY is required"))
	} else if len(v) < 16 {
		errs = append(errs, errors.New("AB_TOKEN_KEY must be at least 16 bytes"))
	} else {
		c.TokenKey = []byte(v)
	}
	if v := get("AB_TOKEN_KEY_PREV", ""); v != "" {
		if len(v) < 16 {
			errs = append(errs, errors.New("AB_TOKEN_KEY_PREV must be at least 16 bytes when set"))
		} else {
			c.PrevTokenKey = []byte(v)
		}
	}
	for _, h := range strings.Split(get("AB_DEFAULT_HOSTS", "localhost,127.0.0.1"), ",") {
		if h = NormalizeHost(h); h != "" {
			c.DefaultHosts = append(c.DefaultHosts, h)
		}
	}
	if len(c.DefaultHosts) == 0 {
		errs = append(errs, errors.New("AB_DEFAULT_HOSTS must list at least one host"))
	}
	if ms, err := strconv.Atoi(get("AB_DECISION_COLLECTOR_TIMEOUT_MS", "25")); err != nil || ms < 1 || ms > 5000 {
		errs = append(errs, errors.New("AB_DECISION_COLLECTOR_TIMEOUT_MS must be an integer in 1..5000"))
	} else {
		c.CollectorTimeout = time.Duration(ms) * time.Millisecond
	}
	if ms, err := strconv.Atoi(get("AB_DECISION_SENSOR_TIMEOUT_MS", "50")); err != nil || ms < 1 || ms > 5000 {
		errs = append(errs, errors.New("AB_DECISION_SENSOR_TIMEOUT_MS must be an integer in 1..5000"))
	} else {
		c.SensorTimeout = time.Duration(ms) * time.Millisecond
	}
	c.HSTS = parseHSTS(get("AB_EDGE_HSTS", ""), c.Env)
	if n, err := strconv.Atoi(get("AB_TARPIT_MAX", "500")); err != nil || n < 0 {
		errs = append(errs, errors.New("AB_TARPIT_MAX must be a non-negative integer"))
	} else {
		c.TarpitMax = n
	}
	for _, p := range strings.Split(get("AB_TRUSTED_PROXIES", ""), ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		pf, err := ParsePrefix(p)
		if err != nil {
			errs = append(errs, fmt.Errorf("AB_TRUSTED_PROXIES: %w", err))
			continue
		}
		c.TrustedProxies = append(c.TrustedProxies, pf)
	}
	c.TCPFPEnabled = truthy(get("AB_TCP_FP_ENABLED", "0"))
	c.HTTP3 = loadHTTP3(get, &errs)
	c.SensorDir = get("AB_SENSOR_DIR", "./sensor/dist")
	c.RTTEnabled = truthy(get("AB_RTT_ENABLED", "1"))
	if v, set := lookup("AB_EDGE_STUN_ADDR"); !set {
		c.STUNAddr = ":3478"
	} else if v = strings.TrimSpace(v); strings.EqualFold(v, "off") || v == "0" {
		c.STUNAddr = ""
	} else {
		c.STUNAddr = v
	}
	if n, err := strconv.Atoi(get("AB_HOST_PORT_EDGE_STUN", "3478")); err != nil || n < 1 || n > 65535 {
		errs = append(errs, errors.New("AB_HOST_PORT_EDGE_STUN must be a port number"))
	} else {
		c.STUNPort = n
	}
	if v := get("AB_FP_HASH_KEY", ""); v != "" {
		c.FPHashKey = []byte(v)
	} else if c.TokenKey != nil {
		// Derived so the device hash works out of the box; set AB_FP_HASH_KEY to keep hashes stable across token-key rotations.
		m := hmac.New(sha256.New, c.TokenKey)
		m.Write([]byte("ab-fp-hash-key-fallback"))
		c.FPHashKey = m.Sum(nil)
		c.FPHashKeyDerived = true
	}
	switch a := strings.ToLower(get("AB_POW_ALG", "sha256")); a {
	case "sha256", "argon2id":
		c.PowAlg = a
	default:
		errs = append(errs, errors.New("AB_POW_ALG must be sha256 or argon2id"))
	}
	var rerr error
	if c.PowSHAMin, c.PowSHAMax, rerr = parseBitRange("AB_POW_SHA_BITS", get("AB_POW_SHA_BITS", "17-21"), 32); rerr != nil {
		errs = append(errs, rerr)
	}
	if c.PowArgonMin, c.PowArgonMax, rerr = parseBitRange("AB_POW_ARGON_BITS", get("AB_POW_ARGON_BITS", "3-6"), 16); rerr != nil {
		errs = append(errs, rerr)
	}
	c.InteractiveEnabled = truthy(get("AB_INTERACTIVE_ENABLED", "0"))
	for _, h := range strings.Split(get("AB_BOTAUTH_TRUSTED", ""), ",") {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			c.BotAuthTrusted = append(c.BotAuthTrusted, h)
		}
	}
	c.BotAuthFetch = truthy(get("AB_BOTAUTH_FETCH", "1"))
	c.DecoyGenerated = truthy(get("AB_DECOY_GENERATED", "1"))
	c.ModelDir = get("AB_MODEL_DIR", "./models")
	if v := get("AB_PAT_ISSUERS", ""); v != "" {
		iss, perr := pat.ParseIssuers(v)
		if perr != nil {
			errs = append(errs, fmt.Errorf("AB_PAT_ISSUERS: %w", perr))
		}
		c.PATIssuers = iss
	}
	if v, set := lookup("AB_ESCALATE_ON"); set || getenv("AB_ESCALATE_ON") != "" {
		c.EscalateOnSet = true
		for _, id := range strings.Split(v, ",") {
			if id = strings.TrimSpace(id); id != "" {
				c.EscalateOn = append(c.EscalateOn, id)
			}
		}
	}
	c.ACME = loadACME(get, &errs)
	c.Pool = loadPool(get, c.Env, &errs)
	loadQUICCapture(get, &c.HTTP3, &errs)
	c.Captcha = loadCaptcha(get, c.Env, &errs)
	c.CloakVerifiedAgents = truthy(get("AB_CLOAK_VERIFIED_AGENTS", "0"))
	c.CloakHTML = getenv("AB_CLOAK_HTML") // raw: HTML whitespace is preserved
	c.CloakHTMLFile = get("AB_CLOAK_HTML_FILE", "")
	if (c.TLSCert == "") != (c.TLSKey == "") {
		errs = append(errs, errors.New("AB_EDGE_TLS_CERT and AB_EDGE_TLS_KEY must be set together"))
	}
	trust, debug := truthy(get("AB_DEV_TRUST_TEST_HEADERS", "0")), truthy(get("AB_DEV_DEBUG", "0"))
	if c.Env == "dev" {
		c.DevTrustTestHeaders, c.DevDebug = trust, debug
	} else {
		if trust {
			c.Warnings = append(c.Warnings, "AB_DEV_TRUST_TEST_HEADERS ignored: AB_ENV is not dev")
		}
		if debug {
			c.Warnings = append(c.Warnings, "AB_DEV_DEBUG ignored: AB_ENV is not dev")
		}
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("invalid configuration: %w", errors.Join(errs...))
	}
	return c, nil
}

func truthy(s string) bool {
	switch strings.ToLower(s) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// ParsePrefix parses a CIDR or a bare IP (as /32 or /128).
func ParsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return netip.PrefixFrom(p.Addr().Unmap(), unmapBits(p)).Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// unmapBits adjusts the prefix length of an IPv4-mapped IPv6 prefix.
func unmapBits(p netip.Prefix) int {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		return p.Bits() - 96
	}
	return p.Bits()
}

// NormalizeHost lowercases a Host header value, strips the port and trailing dot.
func NormalizeHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if h == "" {
		return ""
	}
	if h[0] == '[' { // [v6]:port
		if i := strings.IndexByte(h, ']'); i > 0 {
			return h[1:i]
		}
		return h
	}
	if i := strings.LastIndexByte(h, ':'); i >= 0 && strings.Count(h, ":") == 1 {
		h = h[:i]
	}
	return strings.TrimSuffix(h, ".")
}

// DefaultHSTS is the Strict-Transport-Security value the edge sends in prod (architecture 18.5).
const DefaultHSTS = "max-age=31536000"

// parseHSTS resolves AB_EDGE_HSTS: empty = default for the environment (prod: DefaultHSTS, dev: off), "off" = off.
func parseHSTS(v, env string) string {
	v = strings.TrimSpace(v)
	switch {
	case strings.EqualFold(v, "off"):
		return ""
	case v == "" && env == "prod":
		return DefaultHSTS
	}
	return v
}
