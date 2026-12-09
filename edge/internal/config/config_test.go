package config

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"antibot/internal/contract"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestLoadFromValidation(t *testing.T) {
	good := map[string]string{"AB_IP_HASH_KEY": "k", "AB_TOKEN_KEY": "0123456789abcdef0123"}
	c, err := LoadFrom(env(good))
	if err != nil || c.Env != "dev" || c.HTTPSAddr != ":8443" || c.CollectorTimeout != 25*time.Millisecond || c.SensorTimeout != 50*time.Millisecond || c.TarpitMax != 500 || len(c.DefaultHosts) != 2 {
		t.Fatalf("%v %+v", err, c)
	}
	for name, mut := range map[string]map[string]string{
		"missing keys": {},
		"short token":  {"AB_IP_HASH_KEY": "k", "AB_TOKEN_KEY": "x"},
		"bad env":      {"AB_IP_HASH_KEY": "k", "AB_TOKEN_KEY": good["AB_TOKEN_KEY"], "AB_ENV": "staging"},
		"bad proxy":    {"AB_IP_HASH_KEY": "k", "AB_TOKEN_KEY": good["AB_TOKEN_KEY"], "AB_TRUSTED_PROXIES": "nope"},
		"bad timeout":  {"AB_IP_HASH_KEY": "k", "AB_TOKEN_KEY": good["AB_TOKEN_KEY"], "AB_DECISION_COLLECTOR_TIMEOUT_MS": "0"},
		"half tls":     {"AB_IP_HASH_KEY": "k", "AB_TOKEN_KEY": good["AB_TOKEN_KEY"], "AB_EDGE_TLS_CERT": "c.pem"},
	} {
		if _, err := LoadFrom(env(mut)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	// Dev hooks are only effective in dev.
	m := map[string]string{"AB_IP_HASH_KEY": "k", "AB_TOKEN_KEY": good["AB_TOKEN_KEY"], "AB_DEV_TRUST_TEST_HEADERS": "1", "AB_DEV_DEBUG": "1", "AB_TRUSTED_PROXIES": "10.0.0.0/8, 192.0.2.1"}
	c, _ = LoadFrom(env(m))
	if !c.DevTrustTestHeaders || !c.DevDebug || len(c.TrustedProxies) != 2 {
		t.Fatalf("%+v", c)
	}
	m["AB_ENV"] = "prod"
	c, _ = LoadFrom(env(m))
	if c.DevTrustTestHeaders || c.DevDebug || len(c.Warnings) != 2 {
		t.Fatalf("prod must disable dev hooks: %+v", c)
	}
}

// Cloaking settings parse (AB_CLOAK_VERIFIED_AGENTS / AB_CLOAK_HTML / AB_CLOAK_HTML_FILE).
func TestLoadCloakConfig(t *testing.T) {
	base := map[string]string{"AB_IP_HASH_KEY": "k", "AB_TOKEN_KEY": "0123456789abcdef0123"}
	c, err := LoadFrom(env(base))
	if err != nil || c.CloakVerifiedAgents || c.CloakHTML != "" || c.CloakHTMLFile != "" {
		t.Fatalf("defaults: %v %+v", err, c)
	}
	m := map[string]string{
		"AB_IP_HASH_KEY": "k", "AB_TOKEN_KEY": "0123456789abcdef0123",
		"AB_CLOAK_VERIFIED_AGENTS": "1", "AB_CLOAK_HTML": "<h1>nope</h1>", "AB_CLOAK_HTML_FILE": "/etc/cloak.html",
	}
	c, err = LoadFrom(env(m))
	if err != nil || !c.CloakVerifiedAgents || c.CloakHTML != "<h1>nope</h1>" || c.CloakHTMLFile != "/etc/cloak.html" {
		t.Fatalf("set: %v %+v", err, c)
	}
}

func TestNormalizeHost(t *testing.T) {
	for in, want := range map[string]string{"Example.COM:8443": "example.com", "example.com.": "example.com", "[::1]:80": "::1", "LOCALHOST": "localhost", "": ""} {
		if got := NormalizeHost(in); got != want {
			t.Errorf("%q -> %q want %q", in, got, want)
		}
	}
}

func TestPrefixSet(t *testing.T) {
	var ps []netip.Prefix
	for _, s := range []string{"1.2.3.4/32", "10.0.0.0/8", "2001:db8::/48", "::ffff:192.0.2.0/120"} {
		p, err := ParsePrefix(s)
		if err != nil {
			t.Fatal(err)
		}
		ps = append(ps, p)
	}
	set := NewPrefixSet(ps)
	for ip, want := range map[string]bool{"1.2.3.4": true, "1.2.3.5": false, "10.255.1.1": true, "11.0.0.1": false,
		"2001:db8:0:1::1": true, "2001:db9::1": false, "::ffff:1.2.3.4": true, "192.0.2.77": true, "192.0.3.1": false} {
		if got := set.Contains(netip.MustParseAddr(ip)); got != want {
			t.Errorf("%s: %v want %v", ip, got, want)
		}
	}
	if (*PrefixSet)(nil).Contains(netip.MustParseAddr("1.1.1.1")) || NewPrefixSet(nil).Contains(netip.MustParseAddr("1.1.1.1")) {
		t.Fatal("empty set matched")
	}
}

func rdbFor(t *testing.T) (*miniredis.Miniredis, *redis.Client) {
	mr := miniredis.RunT(t)
	c := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { c.Close() })
	return mr, c
}

func putLink(mr *miniredis.Miniredis, host, slug, dest string) {
	b, _ := json.Marshal(contract.LinkConfig{V: 1, ID: "id-" + slug, Host: host, Slug: slug, DestinationURL: dest, Status: "active"})
	mr.Set(contract.LinkKey(host, slug), string(b))
}

func TestStoreCachingAndNegativeCaching(t *testing.T) {
	mr, rdb := rdbFor(t)
	now := time.Now()
	var hits, misses atomic.Int32
	s := NewStore(rdb, StoreOptions{RedisTimeout: 5 * time.Second, DefaultHosts: []string{"localhost"}, Now: func() time.Time { return now },
		OnCache: func(h bool) {
			if h {
				hits.Add(1)
			} else {
				misses.Add(1)
			}
		}})
	ctx := context.Background()
	putLink(mr, "_default", "a", "https://one.example/")
	r, err := s.Resolve(ctx, "LocalHost:8088", "a")
	if err != nil || r.Link.DestinationURL != "https://one.example/" || r.HostKey != "_default" {
		t.Fatalf("%v %+v", err, r)
	}
	putLink(mr, "_default", "a", "https://two.example/")
	r, _ = s.Resolve(ctx, "localhost", "a") // cached
	if r.Link.DestinationURL != "https://one.example/" || hits.Load() != 1 {
		t.Fatal("expected cached value")
	}
	now = now.Add(5*time.Second + time.Millisecond)
	r, _ = s.Resolve(ctx, "localhost", "a")
	if r.Link.DestinationURL != "https://two.example/" {
		t.Fatal("expected refresh after TTL")
	}
	// Negative caching: 2 s.
	if _, err := s.Resolve(ctx, "localhost", "b"); err != ErrNotFound {
		t.Fatal(err)
	}
	putLink(mr, "_default", "b", "https://b.example/")
	if _, err := s.Resolve(ctx, "localhost", "b"); err != ErrNotFound {
		t.Fatal("negative entry should be cached")
	}
	now = now.Add(2*time.Second + time.Millisecond)
	if _, err := s.Resolve(ctx, "localhost", "b"); err != nil {
		t.Fatal("negative entry should expire after 2s")
	}
	// Unknown host / unverified domain.
	putLink(mr, "x.example", "a", "https://x.example/")
	if _, err := s.Resolve(ctx, "x.example", "a"); err != ErrNotFound {
		t.Fatal("unverified")
	}
	if _, err := s.Resolve(ctx, "_default", "a"); err != ErrNotFound {
		t.Fatal("literal _default host must not resolve")
	}
}

func TestStoreBounded(t *testing.T) {
	mr, rdb := rdbFor(t)
	s := NewStore(rdb, StoreOptions{RedisTimeout: 5 * time.Second, DefaultHosts: []string{"localhost"}, MaxEntries: 10})
	for i := 0; i < 50; i++ {
		slug := "s" + strings.Repeat("x", i)
		putLink(mr, "_default", slug, "https://a.example/")
		if _, err := s.Resolve(context.Background(), "localhost", slug); err != nil {
			t.Fatal(err)
		}
	}
	if s.Len() > 10 {
		t.Fatalf("cache grew to %d", s.Len())
	}
}

func TestStorePubSubInvalidation(t *testing.T) {
	mr, rdb := rdbFor(t)
	s := NewStore(rdb, StoreOptions{RedisTimeout: 5 * time.Second, DefaultHosts: []string{"localhost"}, TTL: time.Hour, NegTTL: time.Hour})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx)
	putLink(mr, "_default", "a", "https://one.example/")
	_, _ = s.Resolve(ctx, "localhost", "a")
	_, _ = s.Resolve(ctx, "localhost", "neg")
	putLink(mr, "_default", "a", "https://two.example/")
	putLink(mr, "_default", "neg", "https://neg.example/")
	time.Sleep(100 * time.Millisecond) // let the subscription establish
	for _, slug := range []string{"a", "neg"} {
		ev, _ := json.Marshal(contract.ConfigEvent{Type: contract.EventLinkUpsert, Host: "_default", Slug: slug})
		mr.Publish(contract.ConfigEventsChannel, string(ev))
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		r, err := s.Resolve(ctx, "localhost", "a")
		r2, err2 := s.Resolve(ctx, "localhost", "neg")
		if err == nil && err2 == nil && r.Link.DestinationURL == "https://two.example/" && r2.Link.DestinationURL == "https://neg.example/" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("pub/sub invalidation not applied")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestStoreDomainEventAndOutageStale(t *testing.T) {
	mr, rdb := rdbFor(t)
	now := time.Now()
	s := NewStore(rdb, StoreOptions{Now: func() time.Time { return now }, RedisTimeout: 5 * time.Second})
	ctx := context.Background()
	mr.Set(contract.DomainKey("d.example"), `{"orgId":"o","verified":true}`)
	putLink(mr, "d.example", "a", "https://one.example/")
	if _, err := s.Resolve(ctx, "d.example", "a"); err != nil {
		t.Fatal(err)
	}
	mr.Set(contract.DomainKey("d.example"), `{"orgId":"o","verified":false}`)
	s.Invalidate(contract.ConfigEvent{Type: contract.EventDomainUpsert, Host: "d.example"})
	if _, err := s.Resolve(ctx, "d.example", "a"); err != ErrNotFound {
		t.Fatal("domain unverified should purge")
	}
	mr.Set(contract.DomainKey("d.example"), `{"orgId":"o","verified":true}`)
	s.Invalidate(contract.ConfigEvent{Type: contract.EventDomainUpsert, Host: "d.example"})
	if _, err := s.Resolve(ctx, "d.example", "a"); err != nil {
		t.Fatal(err)
	}
	mr.Close()
	now = now.Add(time.Minute)
	if r, err := s.Resolve(ctx, "d.example", "a"); err != nil || r.Link.Slug != "a" {
		t.Fatalf("stale-on-error failed: %v", err)
	}
	if _, err := s.Resolve(ctx, "d.example", "unseen"); err == nil || err == ErrNotFound {
		t.Fatalf("uncached lookup during outage must surface an error, got %v", err)
	}
}

func TestWhitelistPerOrgReloadWithin10s(t *testing.T) {
	mr, rdb := rdbFor(t)
	a, b := contract.WhitelistSetKey("orgA"), contract.WhitelistSetKey("orgB")
	mr.SAdd(a, "203.0.113.0/24", "bogus")
	mr.SAdd(contract.WhitelistSetKey(contract.GlobalOrgID), "192.0.2.0/24")
	mr.Set(contract.WhitelistVersionKey, "1")
	w := NewWhitelist(rdb, WhitelistOptions{PollInterval: 30 * time.Millisecond})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go w.Run(ctx)
	ip := netip.MustParseAddr("198.51.100.9")
	in := netip.MustParseAddr("203.0.113.77")
	glob := netip.MustParseAddr("192.0.2.5")
	waitFor := func(org string, addr netip.Addr, want bool, what string) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for w.Contains(org, addr) != want {
			if time.Now().After(deadline) {
				t.Fatal(what)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	waitFor("orgA", in, true, "initial load")
	if w.Contains("orgB", in) || w.Contains("", in) || w.Contains("orgA", ip) || w.Len() != 2 {
		t.Fatal("tenant isolation broken after initial load")
	}
	if !w.Contains("orgA", glob) || !w.Contains("orgB", glob) || !w.Contains("zzz", glob) {
		t.Fatal("_global must apply to every org")
	}
	// Version poll path (full SCAN reload) picks up a brand-new org.
	mr.SAdd(b, "198.51.100.9/32")
	mr.Set(contract.WhitelistVersionKey, "2")
	waitFor("orgB", ip, true, "poll did not pick up change")
	if w.Contains("orgA", ip) {
		t.Fatal("org B's entry leaked to org A")
	}
	// NotifyOrg path (no version bump) reloads just that org.
	mr.SRem(b, "198.51.100.9/32")
	w.NotifyOrg("orgB")
	waitFor("orgB", ip, false, "notify did not reload")
	mr.SAdd(a, "198.51.100.9/32")
	w.Notify()
	waitFor("orgA", ip, true, "notify-all did not reload")
}

func TestWhitelistKeepsSetOnRedisError(t *testing.T) {
	mr, rdb := rdbFor(t)
	mr.SAdd(contract.WhitelistSetKey("orgA"), "203.0.113.0/24")
	w := NewWhitelist(rdb, WhitelistOptions{RedisTimeout: 5 * time.Second})
	if err := w.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	mr.Close()
	if err := w.Reload(context.Background()); err == nil {
		t.Fatal("expected error")
	}
	if !w.Contains("orgA", netip.MustParseAddr("203.0.113.1")) {
		t.Fatal("whitelist dropped on redis error")
	}
}

func TestSTUNURLAndM2Env(t *testing.T) {
	base := map[string]string{"AB_IP_HASH_KEY": "k", "AB_TOKEN_KEY": "0123456789abcdef0123"}
	get := func(extra map[string]string) func(string) string {
		return func(k string) string {
			if v, ok := extra[k]; ok {
				return v
			}
			return base[k]
		}
	}
	c, err := LoadFrom(get(map[string]string{"AB_PUBLIC_BASE_URL": "https://edge.example:8443", "AB_HOST_PORT_EDGE_STUN": "3999"}))
	if err != nil || c.STUNURL() != "stun:edge.example:3999" || c.STUNAddr != ":3478" || !c.RTTEnabled || len(c.FPHashKey) == 0 || !c.FPHashKeyDerived {
		t.Fatalf("%v %+v", err, c)
	}
	c, _ = LoadFrom(get(map[string]string{"AB_EDGE_STUN_ADDR": "off", "AB_RTT_ENABLED": "0", "AB_FP_HASH_KEY": "fpk"}))
	if c.STUNURL() != "" || c.RTTEnabled || string(c.FPHashKey) != "fpk" || c.FPHashKeyDerived {
		t.Fatalf("%+v", c)
	}
	if _, err := LoadFrom(get(map[string]string{"AB_HOST_PORT_EDGE_STUN": "99999"})); err == nil {
		t.Fatal("bad port accepted")
	}
}

func TestLoadFromPow(t *testing.T) {
	base := map[string]string{"AB_IP_HASH_KEY": "k", "AB_TOKEN_KEY": "0123456789abcdef0123"}
	with := func(kv ...string) map[string]string {
		m := map[string]string{}
		for k, v := range base {
			m[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	c, err := LoadFrom(env(base))
	if err != nil {
		t.Fatal(err)
	}
	if a, lo, hi := c.PowParams(); a != "sha256" || lo != 17 || hi != 21 || c.InteractiveEnabled {
		t.Fatalf("defaults: %s %d %d", a, lo, hi)
	}
	c, err = LoadFrom(env(with("AB_POW_ALG", "argon2id", "AB_POW_ARGON_BITS", "2-5", "AB_POW_SHA_BITS", "12", "AB_INTERACTIVE_ENABLED", "1")))
	if err != nil {
		t.Fatal(err)
	}
	if a, lo, hi := c.PowParams(); a != "argon2id" || lo != 2 || hi != 5 || !c.InteractiveEnabled || c.PowSHAMin != 12 || c.PowSHAMax != 12 {
		t.Fatalf("custom: %s %d %d %+v", a, lo, hi, c)
	}
	if len(c.BotAuthTrusted) != 0 || !c.BotAuthFetch {
		t.Fatalf("botauth defaults: %+v", c)
	}
	c, err = LoadFrom(env(with("AB_BOTAUTH_TRUSTED", " Bot.Example.com, ,b.example.org ", "AB_BOTAUTH_FETCH", "0")))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.BotAuthTrusted) != 2 || c.BotAuthTrusted[0] != "bot.example.com" || c.BotAuthTrusted[1] != "b.example.org" || c.BotAuthFetch {
		t.Fatalf("botauth: %+v", c)
	}
	if a, lo, hi := (&Config{}).PowParams(); a != "sha256" || lo != 17 || hi != 21 {
		t.Fatalf("zero config: %s %d %d", a, lo, hi)
	}
	for _, kv := range [][]string{{"AB_POW_ALG", "md5"}, {"AB_POW_SHA_BITS", "21-17"}, {"AB_POW_SHA_BITS", "x"}, {"AB_POW_SHA_BITS", "0-4"}, {"AB_POW_ARGON_BITS", "3-40"}} {
		if _, err := LoadFrom(env(with(kv...))); err == nil {
			t.Errorf("%v: expected error", kv)
		}
	}
}

func TestEscalateOnAndM3Env(t *testing.T) {
	base := map[string]string{"AB_IP_HASH_KEY": "k", "AB_TOKEN_KEY": "0123456789abcdef0123"}
	with := func(kv ...string) map[string]string {
		m := map[string]string{}
		for k, v := range base {
			m[k] = v
		}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	c, err := LoadFrom(env(base))
	if err != nil || !c.DecoyGenerated || c.ModelDir != "./models" || len(c.PATIssuers) != 0 {
		t.Fatalf("%v %+v", err, c)
	}
	// Unset: default for strict/balanced, never for permissive.
	for mode, want := range map[string]int{"strict": 1, "balanced": 1, "": 1, "permissive": 0} {
		if got := c.EscalateFor(mode); len(got) != want || (want == 1 && got[0] != "l3.auto.cdp") {
			t.Fatalf("mode %q: %v", mode, got)
		}
	}
	// Override applies to strict/balanced only.
	c, err = LoadFrom(env(with("AB_ESCALATE_ON", "l3.tamper.native, l3.auto.cdp")))
	if err != nil || len(c.EscalateFor("balanced")) != 2 || c.EscalateFor("permissive") != nil {
		t.Fatalf("%v %v", err, c.EscalateOn)
	}
	// Explicitly empty disables (distinguished from unset through the lookup function).
	c, err = load(env(base), func(k string) (string, bool) {
		if k == "AB_ESCALATE_ON" {
			return "", true
		}
		return base[k], base[k] != ""
	})
	if err != nil || !c.EscalateOnSet || len(c.EscalateFor("strict")) != 0 {
		t.Fatalf("%v %+v", err, c)
	}
	// Unknown IDs are refused by ValidateEscalateOn.
	c, _ = LoadFrom(env(with("AB_ESCALATE_ON", "l3.auto.cdp,nope.x")))
	if err := c.ValidateEscalateOn(func(id string) bool { return id == "l3.auto.cdp" }); err == nil || !strings.Contains(err.Error(), "nope.x") {
		t.Fatalf("err %v", err)
	}
	if _, err := LoadFrom(env(with("AB_PAT_ISSUERS", "{not json"))); err == nil {
		t.Fatal("bad AB_PAT_ISSUERS accepted")
	}
	c, _ = LoadFrom(env(with("AB_DECOY_GENERATED", "0", "AB_MODEL_DIR", "/m")))
	if c.DecoyGenerated || c.ModelDir != "/m" {
		t.Fatalf("%+v", c)
	}
}

func TestPrevTokenKey(t *testing.T) {
	base := map[string]string{"AB_IP_HASH_KEY": "k", "AB_TOKEN_KEY": "0123456789abcdef0123"}
	get := func(extra map[string]string) func(string) string {
		return func(k string) string {
			if v, ok := extra[k]; ok {
				return v
			}
			return base[k]
		}
	}
	c, err := LoadFrom(get(nil))
	if err != nil || c.PrevTokenKey != nil {
		t.Fatalf("unset: %v %q", err, c.PrevTokenKey)
	}
	c, err = LoadFrom(get(map[string]string{"AB_TOKEN_KEY_PREV": "previous-key-0123456789"}))
	if err != nil || string(c.PrevTokenKey) != "previous-key-0123456789" {
		t.Fatalf("set: %v %q", err, c.PrevTokenKey)
	}
	if _, err := LoadFrom(get(map[string]string{"AB_TOKEN_KEY_PREV": "short"})); err == nil {
		t.Fatal("short previous key accepted")
	}
}

func TestHSTSConfig(t *testing.T) {
	base := map[string]string{"AB_IP_HASH_KEY": "k", "AB_TOKEN_KEY": "0123456789abcdef0123"}
	with := func(kv ...string) map[string]string {
		m := map[string]string{}
		for k, v := range base {
			m[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	for name, tc := range map[string]struct {
		env  map[string]string
		want string
	}{
		"dev default off":   {with(), ""},
		"prod default":      {with("AB_ENV", "prod"), "max-age=31536000"},
		"prod off":          {with("AB_ENV", "prod", "AB_EDGE_HSTS", "off"), ""},
		"prod off any case": {with("AB_ENV", "prod", "AB_EDGE_HSTS", "OFF"), ""},
		"prod custom":       {with("AB_ENV", "prod", "AB_EDGE_HSTS", "max-age=60; includeSubDomains"), "max-age=60; includeSubDomains"},
		"dev explicit":      {with("AB_EDGE_HSTS", "max-age=300"), "max-age=300"},
	} {
		c, err := LoadFrom(env(tc.env))
		if err != nil || c.HSTS != tc.want {
			t.Errorf("%s: %v %q want %q", name, err, c.HSTS, tc.want)
		}
	}
}
