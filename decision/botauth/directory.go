package botauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/redis/go-redis/v9"
)

// Directory constants (architecture 16.3).
const (
	// WellKnownPath is where an agent publishes its key directory.
	WellKnownPath = "/.well-known/http-message-signatures-directory"
	// KeyDir is the Redis key prefix of the cached directory: ab:botauth:dir:{host}.
	KeyDir = "ab:botauth:dir:"

	FetchTimeout = 2 * time.Second
	MinTTL       = 5 * time.Minute
	MaxTTL       = 24 * time.Hour
	DefaultTTL   = time.Hour
	NegativeTTL  = MinTTL
	maxBody      = 64 << 10
	maxKeys      = 32
	maxInflight  = 8
)

// State is the outcome of a cache lookup.
type State int

// Lookup states.
const (
	// Miss: nothing cached; a background fetch was started (when fetching is enabled).
	Miss State = iota
	// Hit: the directory is cached.
	Hit
	// Negative: the last fetch failed recently; treat the agent as unverifiable.
	Negative
)

// DirectoryConfig configures a Directory. The zero value fetches over HTTPS
// with a hardened client.
type DirectoryConfig struct {
	// NoFetch disables fetching entirely (AB_BOTAUTH_FETCH=0): lookups only read the cache.
	NoFetch bool
	// Client overrides the HTTP client (tests). When nil a client is built that
	// refuses redirects and non-public destination addresses.
	Client *http.Client
	// URL overrides the directory URL for a host (tests); default https://host + WellKnownPath.
	URL func(host string) string
	// Timeout overrides FetchTimeout.
	Timeout time.Duration
}

// Directory resolves agent hosts to their Ed25519 keys through a Redis cache.
type Directory struct {
	rdb      redis.UniversalClient
	cfg      DirectoryConfig
	client   *http.Client
	sem      chan struct{}
	mu       sync.Mutex
	inflight map[string]struct{}
	wg       sync.WaitGroup
}

// NewDirectory returns a Directory. rdb must not be nil.
func NewDirectory(rdb redis.UniversalClient, cfg DirectoryConfig) *Directory {
	if cfg.Timeout <= 0 {
		cfg.Timeout = FetchTimeout
	}
	if cfg.URL == nil {
		cfg.URL = func(host string) string { return "https://" + host + WellKnownPath }
	}
	d := &Directory{rdb: rdb, cfg: cfg, sem: make(chan struct{}, maxInflight), inflight: map[string]struct{}{}}
	d.client = cfg.Client
	if d.client == nil {
		d.client = hardenedClient(cfg.Timeout)
	}
	return d
}

type cached struct {
	Keys []JWK `json:"keys"`
	Neg  bool  `json:"neg,omitempty"`
}

// Lookup returns the cached keys of host. On a miss it starts a background fetch
// (unless disabled) and returns immediately with state Miss: it never blocks on
// the network. A Redis error is returned as an error.
func (d *Directory) Lookup(ctx context.Context, host string) ([]JWK, State, error) {
	raw, err := d.rdb.Get(ctx, KeyDir+host).Result()
	if errors.Is(err, redis.Nil) {
		d.startFetch(host)
		return nil, Miss, nil
	}
	if err != nil {
		return nil, Miss, err
	}
	var c cached
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		d.startFetch(host)
		return nil, Miss, nil
	}
	if c.Neg {
		return nil, Negative, nil
	}
	return c.Keys, Hit, nil
}

// Wait blocks until the background fetches started so far have finished (tests).
func (d *Directory) Wait() { d.wg.Wait() }

func (d *Directory) startFetch(host string) {
	if d.cfg.NoFetch {
		return
	}
	d.mu.Lock()
	if _, busy := d.inflight[host]; busy || len(d.inflight) >= maxInflight {
		d.mu.Unlock()
		return
	}
	d.inflight[host] = struct{}{}
	d.mu.Unlock()
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		defer func() {
			d.mu.Lock()
			delete(d.inflight, host)
			d.mu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), d.cfg.Timeout)
		defer cancel()
		keys, ttl, err := d.fetch(ctx, host)
		val, ttl := cached{Keys: keys}, clampTTL(ttl)
		if err != nil {
			val, ttl = cached{Neg: true}, NegativeTTL
		}
		b, _ := json.Marshal(val)
		// Use a fresh short context: the fetch context may be nearly expired.
		sctx, scancel := context.WithTimeout(context.Background(), time.Second)
		defer scancel()
		_ = d.rdb.Set(sctx, KeyDir+host, b, ttl).Err()
	}()
}

func clampTTL(ttl time.Duration) time.Duration {
	switch {
	case ttl <= 0:
		return DefaultTTL
	case ttl < MinTTL:
		return MinTTL
	case ttl > MaxTTL:
		return MaxTTL
	}
	return ttl
}

func (d *Directory) fetch(ctx context.Context, host string) ([]JWK, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.cfg.URL(host), nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/http-message-signatures-directory+json, application/json")
	req.Header.Set("User-Agent", "antibot-botauth/1")
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("botauth: directory status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil || len(body) > maxBody {
		return nil, 0, errors.New("botauth: directory body")
	}
	var doc struct {
		Keys []JWK `json:"keys"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, 0, err
	}
	if len(doc.Keys) > maxKeys {
		doc.Keys = doc.Keys[:maxKeys]
	}
	return doc.Keys, maxAge(resp.Header.Get("Cache-Control")), nil
}

// maxAge returns the max-age of a Cache-Control value (0 when absent or no-store).
func maxAge(cc string) time.Duration {
	var out time.Duration
	for _, part := range strings.Split(cc, ",") {
		part = strings.ToLower(strings.TrimSpace(part))
		if part == "no-store" || part == "no-cache" {
			return 0
		}
		if v, ok := strings.CutPrefix(part, "max-age="); ok {
			if n, err := strconv.ParseInt(strings.Trim(v, `"`), 10, 64); err == nil && n > 0 {
				out = time.Duration(n) * time.Second
			}
		}
	}
	return out
}

// nonPublicAddr reports addresses a directory fetch must never reach: loopback, private, link-local (incl. the 169.254.169.254
// metadata address), multicast, unspecified, and (T-055) CGNAT 100.64.0.0/10 (cloud metadata of some providers),
// benchmarking 198.18.0.0/15, documentation and reserved/broadcast ranges, plus IPv6 ULA / documentation / NAT64 translations.
func nonPublicAddr(ip netip.Addr) bool {
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() {
		return true
	}
	for _, p := range extraNonPublic {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

var extraNonPublic = func() []netip.Prefix {
	var out []netip.Prefix
	for _, c := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "240.0.0.0/4", "255.255.255.255/32", "64:ff9b::/96", "2001:db8::/32", "100::/64",
	} {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}()

func hardenedClient(timeout time.Duration) *http.Client {
	dialer := &net.Dialer{
		Timeout: timeout,
		// Control runs after DNS resolution, so a hostile name cannot point us at internal addresses.
		Control: func(_, address string, _ syscall.RawConn) error {
			h, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip, err := netip.ParseAddr(h)
			if err != nil {
				return err
			}
			ip = ip.Unmap()
			if nonPublicAddr(ip) {
				return errors.New("botauth: refusing non-public address")
			}
			return nil
		},
	}
	return &http.Client{
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			DialContext:         dialer.DialContext,
			ForceAttemptHTTP2:   true,
			TLSHandshakeTimeout: timeout,
			DisableKeepAlives:   true,
		},
	}
}
