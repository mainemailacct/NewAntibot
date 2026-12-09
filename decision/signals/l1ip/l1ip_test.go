package l1ip_test

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"antibot/decision/ipintel"
	"antibot/decision/ipintel/ipinteltest"
	"antibot/decision/signal"
	"antibot/decision/signals/l1ip"
	"antibot/internal/contract"
)

const (
	chromeUA    = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
	googlebotUA = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
	bingbotUA   = "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)"
	fbUA        = "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)"
)

type resolver struct {
	ptr map[string][]string
	fwd map[string][]string
}

func (r resolver) LookupAddr(_ context.Context, a string) ([]string, error) {
	if v, ok := r.ptr[a]; ok {
		return v, nil
	}
	return nil, &net.DNSError{IsNotFound: true}
}
func (r resolver) LookupHost(_ context.Context, h string) ([]string, error) {
	if v, ok := r.fwd[h]; ok {
		return v, nil
	}
	return nil, &net.DNSError{IsNotFound: true}
}

func newIntel(t testing.TB, res ipintel.Resolver) *ipintel.Intel {
	t.Helper()
	if res == nil {
		res = resolver{} // never hit the real DNS in unit tests
	}
	dir := t.TempDir()
	ipinteltest.WriteDBs(t, dir, false)
	ipinteltest.WriteFeeds(t, dir)
	in, err := ipintel.Load(context.Background(), ipintel.Options{DataDir: dir, Resolver: res})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = in.Close() })
	return in
}

func collect(t testing.TB, c signal.Collector, ip, ua string) []signal.Signal {
	t.Helper()
	rc := &signal.RequestContext{ClientIP: netip.MustParseAddr(ip), UserAgent: ua, IPHash: "hash-" + ip}
	out, err := c.Collect(context.Background(), rc)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func ids(ss []signal.Signal) map[string]signal.Signal {
	m := map[string]signal.Signal{}
	for _, s := range ss {
		m[s.ID] = s
	}
	return m
}

func TestDefs(t *testing.T) {
	c := l1ip.New(newIntel(t, nil), nil)
	want := map[string]struct {
		w   float64
		cat signal.Category
	}{
		"l1.ip.tor_exit":              {3.0, signal.CatTor},
		"l1.ip.known_bad":             {3.5, signal.CatKnownBad},
		"l1.ip.open_proxy":            {2.5, signal.CatProxy},
		"l1.ip.flagged":               {2.0, signal.CatKnownBad},
		"l1.asn.datacenter":           {3.2, signal.CatDatacenter},
		"l1.asn.residential":          {-0.6, signal.CatNone},
		"l1.asn.mobile":               {-0.9, signal.CatNone},
		"l1.agent.verified":           {0, signal.CatVerifiedAgent},
		"l1.agent.claimed_unverified": {4.0, signal.CatAutomationTool},
	}
	defs := c.Defs()
	if len(defs) != len(want) {
		t.Fatalf("%d defs, want %d", len(defs), len(want))
	}
	reg := signal.NewRegistry()
	if err := reg.Register(defs...); err != nil {
		t.Fatal(err)
	}
	for _, d := range defs {
		w, ok := want[d.ID]
		if !ok || d.DefaultWeight != w.w || d.Category != w.cat || d.Description == "" || d.Layer != signal.LayerNetwork {
			t.Errorf("bad def %+v (want %+v)", d, w)
		}
	}
	if c.Name() != "l1ip" || c.Layer() != signal.LayerNetwork {
		t.Error("name/layer")
	}
}

func TestSignals(t *testing.T) {
	c := l1ip.New(newIntel(t, nil), nil)
	cases := []struct {
		name string
		ip   string
		ua   string
		want []string // exact signal ID set
		conf map[string]float64
	}{
		{"clean unknown", "9.9.9.9", chromeUA, nil, nil},
		{"unknown asn org", ipinteltest.UnknownASNIP, chromeUA, nil, nil},
		{"tor", ipinteltest.TorIP, chromeUA, []string{"l1.ip.tor_exit"}, nil},
		{"tor v6", "2001:db8:dead::1", chromeUA, []string{"l1.ip.tor_exit"}, nil},
		{"firehol", ipinteltest.BadIP, chromeUA, []string{"l1.ip.known_bad"}, nil},
		{"spamhaus", ipinteltest.SpamhausIP, chromeUA, []string{"l1.ip.known_bad"}, nil},
		{"proxy", ipinteltest.ProxyIP, chromeUA, []string{"l1.ip.open_proxy"}, nil},
		{"datacenter asn", ipinteltest.AWSIP, chromeUA, []string{"l1.asn.datacenter"}, map[string]float64{"l1.asn.datacenter": 0.9}},
		{"datacenter range (no asn)", ipinteltest.CloudRangeIP, chromeUA, []string{"l1.asn.datacenter"}, map[string]float64{"l1.asn.datacenter": 0.9}},
		{"datacenter name only is weaker", ipinteltest.NameHostingIP, chromeUA, []string{"l1.asn.datacenter"}, map[string]float64{"l1.asn.datacenter": 0.5}},
		{"residential asn", ipinteltest.SwisscomIP, chromeUA, []string{"l1.asn.residential"}, map[string]float64{"l1.asn.residential": 0.8}},
		{"residential v6", ipinteltest.SwisscomIPv6, chromeUA, []string{"l1.asn.residential"}, nil},
		{"residential name only is weaker", ipinteltest.NameBroadbndIP, chromeUA, []string{"l1.asn.residential"}, map[string]float64{"l1.asn.residential": 0.4}},
		{"mobile asn", ipinteltest.TMobileIP, chromeUA, []string{"l1.asn.mobile"}, map[string]float64{"l1.asn.mobile": 0.8}},
		{"mobile name only", ipinteltest.NameMobileIP, chromeUA, []string{"l1.asn.mobile"}, map[string]float64{"l1.asn.mobile": 0.4}},
		// private: no IP signals at all, even with a spoofed agent UA
		{"private rfc1918", ipinteltest.PrivateIP, googlebotUA, nil, nil},
		{"private cgnat", ipinteltest.CGNATIP, chromeUA, nil, nil},
		{"private loopback", ipinteltest.LoopbackIPv4, chromeUA, nil, nil},
		{"private ula", ipinteltest.ULAIPv6, chromeUA, nil, nil},
		{"private link-local v6", ipinteltest.LinkLocalIPv6, chromeUA, nil, nil},
		// agents
		{"googlebot from google range", ipinteltest.GoogleIP, googlebotUA, []string{"l1.agent.verified"}, nil},
		{"googlebot v6 feed range", "2001:4860:4801:10::5", googlebotUA, []string{"l1.agent.verified"}, nil},
		{"googlebot spoofed from aws", ipinteltest.AWSIP, googlebotUA, []string{"l1.agent.claimed_unverified", "l1.asn.datacenter"}, nil},
		{"googlebot spoofed from residential", ipinteltest.SwisscomIP, googlebotUA, []string{"l1.agent.claimed_unverified", "l1.asn.residential"}, nil},
		{"bingbot range", ipinteltest.BingRangeIP, bingbotUA, []string{"l1.agent.verified"}, nil},
		{"bingbot spoofed", ipinteltest.AWSIP, bingbotUA, []string{"l1.agent.claimed_unverified", "l1.asn.datacenter"}, nil},
		{"facebook from meta asn", ipinteltest.MetaIP, fbUA, []string{"l1.agent.verified"}, nil},
		{"facebook spoofed", ipinteltest.AWSIP, fbUA, []string{"l1.agent.claimed_unverified", "l1.asn.datacenter"}, nil},
		{"human UA from google ASN is only datacenter", ipinteltest.GoogleIP, chromeUA, []string{"l1.asn.datacenter"}, nil},
		{"agent claim, no data about ip", "9.9.9.9", googlebotUA, []string{"l1.agent.claimed_unverified"}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ids(collect(t, c, tc.ip, tc.ua))
			if len(got) != len(tc.want) {
				t.Fatalf("signals = %v, want %v", keys(got), tc.want)
			}
			for _, id := range tc.want {
				s, ok := got[id]
				if !ok {
					t.Fatalf("missing %s in %v", id, keys(got))
				}
				if s.Layer != signal.LayerNetwork || s.Score != 1 || s.Confidence <= 0 || s.Detail == "" {
					t.Errorf("malformed %+v", s)
				}
				if w, ok := tc.conf[id]; ok && s.Confidence != w {
					t.Errorf("%s confidence %v want %v", id, s.Confidence, w)
				}
			}
		})
	}
}

func keys(m map[string]signal.Signal) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestAgentVetoes(t *testing.T) {
	c := l1ip.New(newIntel(t, nil), nil)
	v := ids(collect(t, c, ipinteltest.GoogleIP, googlebotUA))["l1.agent.verified"]
	if v.Veto != signal.VetoAllow || v.Category != signal.CatVerifiedAgent || v.Evidence["agent"] != "googlebot" || v.Evidence["method"] != "range" {
		t.Errorf("verified: %+v", v)
	}
	u := ids(collect(t, c, ipinteltest.AWSIP, googlebotUA))["l1.agent.claimed_unverified"]
	if u.Veto != signal.VetoBot || u.Category != signal.CatAutomationTool {
		t.Errorf("unverified: %+v", u)
	}
	// Evidence must not leak the raw IP.
	for _, s := range []signal.Signal{v, u} {
		for _, val := range s.Evidence {
			if val == ipinteltest.AWSIP || val == ipinteltest.GoogleIP {
				t.Error("raw IP in evidence")
			}
		}
		if s.Detail == ipinteltest.AWSIP {
			t.Error("raw IP in detail")
		}
	}
	m := ids(collect(t, c, ipinteltest.MetaIP, fbUA))["l1.agent.verified"]
	if m.Evidence["method"] != "asn" {
		t.Errorf("meta method: %+v", m)
	}
}

func TestVerifiedByRDNSAfterFirstRequest(t *testing.T) {
	res := resolver{
		ptr: map[string][]string{"203.0.113.9": {"crawl-1.googlebot.com."}},
		fwd: map[string][]string{"crawl-1.googlebot.com": {"203.0.113.9"}},
	}
	in := newIntel(t, res)
	c := l1ip.New(in, nil)
	first := ids(collect(t, c, ipinteltest.NameHostingIP, googlebotUA))
	if _, ok := first["l1.agent.claimed_unverified"]; !ok {
		t.Fatalf("first request relies on ranges only: %v", keys(first))
	}
	in.RDNS().Wait()
	second := ids(collect(t, c, ipinteltest.NameHostingIP, googlebotUA))
	v, ok := second["l1.agent.verified"]
	if !ok || len(second) != 1 || v.Evidence["method"] != "rdns" {
		t.Fatalf("after rdns: %v", second)
	}
}

func TestFlaggedRedis(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	in := newIntel(t, nil)
	c := l1ip.New(in, rdb)

	rc := &signal.RequestContext{ClientIP: netip.MustParseAddr("9.9.9.9"), UserAgent: chromeUA, IPHash: "abc123"}
	out, err := c.Collect(context.Background(), rc)
	if err != nil || len(out) != 0 {
		t.Fatalf("not flagged yet: %v %v", out, err)
	}
	if err := mr.Set(contract.FlaggedKey("abc123"), `{"reason":"x","risk":93.1,"ts":"2026-11-24T00:00:00Z"}`); err != nil {
		t.Fatal(err)
	}
	out, err = c.Collect(context.Background(), rc)
	if err != nil {
		t.Fatal(err)
	}
	s, ok := ids(out)["l1.ip.flagged"]
	if !ok || s.Category != signal.CatKnownBad {
		t.Fatalf("flagged: %v", out)
	}
	if s.Confidence != 0.9 {
		t.Errorf("default confidence %v", s.Confidence)
	}
	// A flag written for a shared address carries a reduced confidence (T-027b).
	if err := mr.Set(contract.FlaggedKey("abc123"), `{"reason":"x","risk":93.1,"ts":"2026-11-24T00:00:00Z","conf":0.5,"class":"shared"}`); err != nil {
		t.Fatal(err)
	}
	out, _ = c.Collect(context.Background(), rc)
	if s := ids(out)["l1.ip.flagged"]; s.Confidence != 0.5 {
		t.Errorf("shared flag confidence %v", s.Confidence)
	}
	// Disabled when rdb is nil.
	cn := l1ip.New(in, nil)
	if out, _ := cn.Collect(context.Background(), rc); len(out) != 0 {
		t.Errorf("rdb nil must disable flagged: %v", out)
	}
	// Private IPs are never flagged.
	rc2 := &signal.RequestContext{ClientIP: netip.MustParseAddr("10.0.0.1"), UserAgent: chromeUA, IPHash: "abc123"}
	if out, _ := c.Collect(context.Background(), rc2); len(out) != 0 {
		t.Errorf("private: %v", out)
	}
	// Redis outage degrades only the flagged signal.
	mr.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	rc3 := &signal.RequestContext{ClientIP: netip.MustParseAddr(ipinteltest.AWSIP), UserAgent: chromeUA, IPHash: "abc123"}
	out, err = c.Collect(ctx, rc3)
	if err != nil {
		t.Fatalf("redis failure must not fail collector: %v", err)
	}
	if _, ok := ids(out)["l1.asn.datacenter"]; !ok {
		t.Errorf("other signals must survive: %v", out)
	}
}

func TestContextDeadline(t *testing.T) {
	c := l1ip.New(newIntel(t, nil), nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rc := &signal.RequestContext{ClientIP: netip.MustParseAddr(ipinteltest.AWSIP), UserAgent: chromeUA}
	if _, err := c.Collect(ctx, rc); err == nil {
		t.Error("expected ctx error")
	}
}

func TestInvalidIP(t *testing.T) {
	c := l1ip.New(newIntel(t, nil), nil)
	out, err := c.Collect(context.Background(), &signal.RequestContext{UserAgent: chromeUA})
	if err != nil || out != nil {
		t.Errorf("%v %v", out, err)
	}
}

func TestConcurrentCollect(t *testing.T) {
	c := l1ip.New(newIntel(t, nil), nil)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				collect(t, c, ipinteltest.AWSIP, googlebotUA)
				collect(t, c, ipinteltest.GoogleIP, googlebotUA)
			}
		}()
	}
	wg.Wait()
}

func BenchmarkCollectHuman(b *testing.B) {
	c := l1ip.New(newIntel(b, nil), nil)
	rc := &signal.RequestContext{ClientIP: netip.MustParseAddr(ipinteltest.SwisscomIP), UserAgent: chromeUA}
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = c.Collect(ctx, rc)
	}
}

func BenchmarkCollectDatacenterGooglebot(b *testing.B) {
	c := l1ip.New(newIntel(b, nil), nil)
	rc := &signal.RequestContext{ClientIP: netip.MustParseAddr(ipinteltest.AWSIP), UserAgent: googlebotUA}
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = c.Collect(ctx, rc)
	}
}

// T-055: a shared-address flag applies only to the bot devices it lists; the next human device is not flagged.
func TestSharedFlagPerDevice(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	c := l1ip.New(newIntel(t, nil), rdb)
	val := `{"reason":"x","risk":93.1,"ts":"2026-11-24T00:00:00Z","conf":0.5,"class":"shared","devs":["botA","botB"]}`
	if err := mr.Set(contract.FlaggedKey("cgnat1"), val); err != nil {
		t.Fatal(err)
	}
	mk := func(dev string) *signal.RequestContext {
		return &signal.RequestContext{ClientIP: netip.MustParseAddr("9.9.9.9"), UserAgent: chromeUA, IPHash: "cgnat1",
			Attrs: map[string]string{signal.AttrDeviceID: dev}}
	}
	for dev, want := range map[string]bool{"botA": true, "botB": true, "humanC": false, "": false} {
		out, err := c.Collect(context.Background(), mk(dev))
		if err != nil {
			t.Fatal(err)
		}
		if _, got := ids(out)["l1.ip.flagged"]; got != want {
			t.Errorf("device %q: flagged=%v want %v", dev, got, want)
		}
	}
	// Datacenter flags (no class) and legacy shared flags without a device list still apply to everyone.
	for _, legacy := range []string{`{"reason":"x","risk":93.1,"ts":"2026-11-24T00:00:00Z"}`,
		`{"reason":"x","risk":93.1,"ts":"2026-11-24T00:00:00Z","conf":0.5,"class":"shared"}`} {
		_ = mr.Set(contract.FlaggedKey("cgnat1"), legacy)
		out, _ := c.Collect(context.Background(), mk("humanC"))
		if _, ok := ids(out)["l1.ip.flagged"]; !ok {
			t.Errorf("legacy flag %s must apply to every device", legacy)
		}
	}
}
