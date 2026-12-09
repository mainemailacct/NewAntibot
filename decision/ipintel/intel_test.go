package ipintel_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"antibot/decision/ipintel"
	"antibot/decision/ipintel/ipinteltest"
)

func load(t testing.TB, city bool, opts ipintel.Options) *ipintel.Intel {
	t.Helper()
	dir := t.TempDir()
	ipinteltest.WriteDBs(t, dir, city)
	ipinteltest.WriteFeeds(t, dir)
	opts.DataDir = dir
	if opts.Resolver == nil {
		opts.Resolver = &fakeResolver{} // never hit the real DNS in unit tests
	}
	in, err := ipintel.Load(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = in.Close() })
	return in
}

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestLookupClassification(t *testing.T) {
	in := load(t, false, ipintel.Options{})
	cases := []struct {
		name   string
		ip     string
		cc     string
		asn    uint32
		class  string
		source string
	}{
		{"aws asn", ipinteltest.AWSIP, "US", 16509, "datacenter", "asn"},
		{"google v6 asn", ipinteltest.GoogleIPv6, "IE", 15169, "datacenter", "asn"},
		{"swisscom residential", ipinteltest.SwisscomIP, "CH", 3303, "residential", "asn"},
		{"swisscom v6 residential", ipinteltest.SwisscomIPv6, "CH", 3303, "residential", "asn"},
		{"tmobile mobile", ipinteltest.TMobileIP, "US", 21928, "mobile", "asn"},
		{"name hosting", ipinteltest.NameHostingIP, "DE", 64500, "hosting", "name"},
		{"name residential", ipinteltest.NameBroadbndIP, "GB", 64501, "residential", "name"},
		{"name mobile", ipinteltest.NameMobileIP, "FR", 64502, "mobile", "name"},
		{"unknown org", ipinteltest.UnknownASNIP, "NL", 64503, "unknown", ""},
		{"cloud range without asn", ipinteltest.CloudRangeIP, "", 0, "datacenter", "range"},
		{"gcp range", ipinteltest.GCPRangeIP, "", 0, "datacenter", "range"},
		{"no data at all", "9.9.9.9", "", 0, "unknown", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			i := in.Lookup(addr(c.ip))
			if i.Private {
				t.Fatal("not private")
			}
			if i.Country != c.cc || i.ASN != c.asn || string(i.Class) != c.class || i.ClassSource != c.source {
				t.Errorf("got cc=%q asn=%d class=%q src=%q; want %q %d %q %q", i.Country, i.ASN, i.Class, i.ClassSource, c.cc, c.asn, c.class, c.source)
			}
		})
	}
}

func TestClassResolutionOrder(t *testing.T) {
	// A cloud-range IP inside a residential-ASN network resolves to datacenter
	// (range wins over residential ASN); datacenter ASN wins over name hints.
	in := load(t, false, ipintel.Options{})
	if got := in.Lookup(addr(ipinteltest.AWSIP)); got.Class != "datacenter" {
		t.Fatalf("aws: %v", got.Class)
	}
	// Meta's ASN is not in the datacenter seed -> falls through to name heuristics ("platforms"... none) -> unknown.
	if got := in.Lookup(addr(ipinteltest.MetaIP)); got.ASN != 32934 || got.Class != "unknown" {
		t.Fatalf("meta: %+v", got)
	}
}

func TestListLookups(t *testing.T) {
	in := load(t, false, ipintel.Options{})
	cases := []struct {
		ip              string
		tor, bad, proxy bool
	}{
		{ipinteltest.TorIP, true, false, false},
		{"2001:db8:dead::1", true, false, false},
		{ipinteltest.BadIP, false, true, false},
		{ipinteltest.SpamhausIP, false, true, false},
		{"2a00:dead::5", false, true, false},
		{ipinteltest.ProxyIP, false, false, true},
		{"2001:db8:beef::1", false, false, true},
		{"8.8.4.4", false, false, false},
	}
	for _, c := range cases {
		i := in.Lookup(addr(c.ip))
		if i.Tor != c.tor || i.KnownBad != c.bad || i.OpenProxy != c.proxy {
			t.Errorf("%s: tor=%v bad=%v proxy=%v", c.ip, i.Tor, i.KnownBad, i.OpenProxy)
		}
	}
}

func TestPrivateRanges(t *testing.T) {
	in := load(t, false, ipintel.Options{})
	for _, ip := range []string{"10.1.1.1", "172.16.5.5", "192.168.1.10", "127.0.0.1", "::1", "169.254.1.1", "fe80::1",
		"100.64.1.1", "100.127.255.254", "fd12:3456::1", "fc00::1", "0.0.0.0", "::ffff:10.0.0.1", "224.0.0.1"} {
		i := in.Lookup(addr(ip))
		if !i.Private || i.ASN != 0 || i.Class != "" {
			t.Errorf("%s should be private and empty: %+v", ip, i)
		}
	}
	for _, ip := range []string{"100.63.255.255", "100.128.0.0", "172.32.0.1", "8.8.8.8", "2001:4860:4860::8888"} {
		if in.Lookup(addr(ip)).Private {
			t.Errorf("%s must not be private", ip)
		}
	}
}

func TestGeoCityAndCountryFallback(t *testing.T) {
	city := load(t, true, ipintel.Options{})
	i := city.Lookup(addr(ipinteltest.SwisscomIP))
	if i.Country != "CH" || i.City != "Zurich" || i.Region != "Zurich" || i.Timezone != "Europe/Zurich" {
		t.Errorf("city db: %+v", i)
	}
	country := load(t, false, ipintel.Options{})
	i = country.Lookup(addr(ipinteltest.SwisscomIP))
	if i.Country != "CH" || i.City != "" {
		t.Errorf("country db: %+v", i)
	}
}

func TestMissingDataDegradesGracefully(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	in, err := ipintel.Load(context.Background(), ipintel.Options{DataDir: t.TempDir(), Logger: log})
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	for i := 0; i < 3; i++ {
		in.Refresh(context.Background())
	}
	got := in.Lookup(addr("16.1.2.3"))
	if got.Country != "" || got.ASN != 0 || got.Class != "unknown" {
		t.Errorf("empty lookup expected: %+v", got)
	}
	if n := strings.Count(buf.String(), "no dbip country/city mmdb found"); n != 1 {
		t.Errorf("geo warning must be logged exactly once, got %d\n%s", n, buf.String())
	}
	// Seed lists still work without any file: Googlebot seed range verifies.
	if v, m := in.VerifyAgent("googlebot", addr("66.249.64.1")); v != ipintel.AgentVerified || m != ipintel.MethodRange {
		t.Errorf("seed verify: %v %v", v, m)
	}
	// And a no-DataDir Intel works too.
	in2, _ := ipintel.Load(context.Background(), ipintel.Options{})
	defer in2.Close()
	if in2.Lookup(addr("1.1.1.1")).Class != "unknown" {
		t.Error("no datadir lookup")
	}
}

func TestSeedListSizes(t *testing.T) {
	// The seed ASN lists ship in the binary; sanity-check minimum coverage via lookups
	// through the exported accessor.
	dc, mob, res := ipintel.SeedCounts()
	if dc < 80 || mob < 40 || res < 60 {
		t.Fatalf("seed too small: dc=%d mobile=%d residential=%d", dc, mob, res)
	}
}

func TestVerifyAgent(t *testing.T) {
	in := load(t, false, ipintel.Options{Resolver: &fakeResolver{}})
	cases := []struct {
		name   string
		agent  string
		ip     string
		want   ipintel.AgentVerdict
		method ipintel.AgentMethod
	}{
		{"googlebot seed range", "googlebot", ipinteltest.GoogleIP, ipintel.AgentVerified, ipintel.MethodRange},
		{"googlebot feed range", "googlebot", ipinteltest.GooglebotFeed, ipintel.AgentVerified, ipintel.MethodRange},
		{"googlebot v6 feed", "googlebot", "2001:4860:4801:10::9", ipintel.AgentVerified, ipintel.MethodRange},
		{"google special crawler", "googlebot", "64.233.172.5", ipintel.AgentVerified, ipintel.MethodRange},
		{"googlebot from aws", "googlebot", ipinteltest.AWSIP, ipintel.AgentUnverified, ""},
		{"googlebot from google cloud asn is not enough", "googlebot", ipinteltest.GoogleIPv6, ipintel.AgentUnverified, ""},
		{"bingbot range", "bingbot", ipinteltest.BingRangeIP, ipintel.AgentVerified, ipintel.MethodRange},
		{"bingbot from aws", "bingbot", ipinteltest.AWSIP, ipintel.AgentUnverified, ""},
		{"applebot", "applebot", ipinteltest.AppleBotIP, ipintel.AgentVerified, ipintel.MethodRange},
		{"applebot spoof", "applebot", ipinteltest.AWSIP, ipintel.AgentUnverified, ""},
		{"meta by owner asn", "meta", ipinteltest.MetaIP, ipintel.AgentVerified, ipintel.MethodASN},
		{"meta spoof from aws", "meta", ipinteltest.AWSIP, ipintel.AgentUnverified, ""},
		{"ddg listed", "duckduckbot", ipinteltest.DuckDuckBotIP, ipintel.AgentVerified, ipintel.MethodRange},
		{"ddg miss is unknown (incomplete data)", "duckduckbot", ipinteltest.AWSIP, ipintel.AgentUnknown, ""},
		{"unknown agent", "nonesuch", ipinteltest.AWSIP, ipintel.AgentUnknown, ""},
	}
	for _, c := range cases {
		v, m := in.VerifyAgent(c.agent, addr(c.ip))
		if v != c.want || m != c.method {
			t.Errorf("%s: got %v/%q want %v/%q", c.name, v, m, c.want, c.method)
		}
	}
	in.RDNS().Wait()
}

func TestDetectAgent(t *testing.T) {
	cases := map[string]string{
		"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)":                                                               "googlebot",
		"Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X) AppleWebKit/537.36 (compatible; Googlebot/2.1)":                                            "googlebot",
		"Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)":                                                                "bingbot",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/13.1.1 Safari/605.1.15 (Applebot/0.1)": "applebot",
		"facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)":                                                              "meta",
		"WhatsApp/2.23.20.0 A": "meta",
		"Twitterbot/1.0":       "twitter",
		"LinkedInBot/1.0 (compatible; Mozilla/5.0; Apache-HttpClient +http://www.linkedin.com)": "linkedin",
		"TelegramBot (like TwitterBot)": "twitter", // first table match; either way an agent
		"Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1": "",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36":                         "",
		"": "",
	}
	for ua, want := range cases {
		if got := ipintel.DetectAgent(ua); got != want {
			t.Errorf("DetectAgent(%.50q) = %q, want %q", ua, got, want)
		}
	}
}

// ---- rDNS ----

type fakeResolver struct {
	mu   sync.Mutex
	ptr  map[string][]string
	fwd  map[string][]string
	errs map[string]error
	n    int
}

func (f *fakeResolver) LookupAddr(_ context.Context, a string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	if err := f.errs[a]; err != nil {
		return nil, err
	}
	if v, ok := f.ptr[a]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
}

func (f *fakeResolver) LookupHost(_ context.Context, h string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if v, ok := f.fwd[h]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
}

func TestRDNSVerification(t *testing.T) {
	fr := &fakeResolver{
		ptr: map[string][]string{
			"203.0.113.9":  {"crawl-203-0-113-9.googlebot.com."},
			"198.51.100.7": {"fake.googlebot.com.evil.example."}, // wrong suffix
			"192.0.2.77":   {"crawl-1.googlebot.com."},           // forward mismatch
			"100.0.0.1":    {"msnbot-100-0-0-1.search.msn.com."}, // bing OK
			"2a00:1450::1": {"crawl.googlebot.com."},             // v6 forward-confirmed
		},
		fwd: map[string][]string{
			"crawl-203-0-113-9.googlebot.com": {"203.0.113.9"},
			"crawl-1.googlebot.com":           {"66.249.1.1"},
			"msnbot-100-0-0-1.search.msn.com": {"100.0.0.1"},
			"crawl.googlebot.com":             {"2a00:1450::1"},
		},
		errs: map[string]error{"37.1.2.3": errors.New("servfail")},
	}
	in := load(t, false, ipintel.Options{Resolver: fr})
	rd := in.RDNS()

	// First request is never blocked and never verified by rDNS yet.
	start := time.Now()
	v, _ := in.VerifyAgent("googlebot", addr("203.0.113.9"))
	if v != ipintel.AgentUnverified {
		t.Fatalf("first sight must rely on ranges only: %v", v)
	}
	if time.Since(start) > time.Second {
		t.Fatal("VerifyAgent blocked")
	}
	rd.Wait()
	if v, m := in.VerifyAgent("googlebot", addr("203.0.113.9")); v != ipintel.AgentVerified || m != ipintel.MethodRDNS {
		t.Fatalf("after async rdns: %v %v", v, m)
	}
	// Cached: no extra resolver traffic.
	n := fr.n
	for i := 0; i < 5; i++ {
		in.VerifyAgent("googlebot", addr("203.0.113.9"))
	}
	rd.Wait()
	if fr.n != n {
		t.Errorf("verified result must be cached (lookups %d -> %d)", n, fr.n)
	}

	for _, c := range []struct {
		agent, ip string
		want      ipintel.AgentVerdict
	}{
		{"googlebot", "198.51.100.7", ipintel.AgentUnverified},
		{"googlebot", "192.0.2.77", ipintel.AgentUnverified},
		{"googlebot", "37.1.2.3", ipintel.AgentUnverified}, // resolver error
		{"googlebot", "2a00:1450::1", ipintel.AgentVerified},
		{"bingbot", "100.0.0.1", ipintel.AgentVerified},
		{"googlebot", "100.0.0.1", ipintel.AgentUnverified}, // bing PTR is not google
	} {
		in.VerifyAgent(c.agent, addr(c.ip))
		rd.Wait()
		got, _ := in.VerifyAgent(c.agent, addr(c.ip))
		if got != c.want {
			t.Errorf("%s %s: got %v want %v", c.agent, c.ip, got, c.want)
		}
	}
}

func TestRDNSVerifierCacheAndConcurrency(t *testing.T) {
	fr := &fakeResolver{
		ptr: map[string][]string{"203.0.113.9": {"c.googlebot.com."}},
		fwd: map[string][]string{"c.googlebot.com": {"203.0.113.9"}},
	}
	v := ipintel.NewRDNSVerifier(ipintel.RDNSOptions{Resolver: fr, Concurrency: 2})
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); v.Check("googlebot", addr("203.0.113.9")) }()
	}
	wg.Wait()
	v.Wait()
	if ok, known := v.Check("googlebot", addr("203.0.113.9")); !ok || !known {
		t.Fatal("expected cached verified result")
	}
	if fr.n != 1 {
		t.Errorf("duplicate in-flight lookups must be coalesced: %d", fr.n)
	}
	if ok, known := v.Check("meta", addr("203.0.113.9")); ok || known {
		t.Error("agents without rdns suffixes never verify via rdns")
	}
	var nilV *ipintel.RDNSVerifier
	if ok, known := nilV.Check("googlebot", addr("1.1.1.1")); ok || known {
		t.Error("nil verifier")
	}
}

// ---- refresh / feed cache ----

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func resp(code int, body string, hdr map[string]string) *http.Response {
	h := http.Header{}
	for k, v := range hdr {
		h.Set(k, v)
	}
	return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: h}
}

func TestRefreshDownloadsAndKeepsLastGood(t *testing.T) {
	dir := t.TempDir()
	feeds := []ipintel.Feed{{Name: "tor_exits", URL: "https://feeds.test/tor", Format: ipintel.FormatText, Kind: ipintel.KindTor}}
	var mu sync.Mutex
	mode := "ok"
	var gotINM string
	client := &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		defer mu.Unlock()
		gotINM = r.Header.Get("If-None-Match")
		switch mode {
		case "ok":
			return resp(200, "7.7.7.7\n", map[string]string{"ETag": `"v1"`}), nil
		case "304":
			return resp(304, "", nil), nil
		case "junk":
			return resp(200, "<html>oops</html>", nil), nil
		case "500":
			return resp(500, "boom", nil), nil
		}
		return nil, errors.New("network down")
	})}
	in, err := ipintel.Load(context.Background(), ipintel.Options{DataDir: dir, HTTPClient: client, Feeds: feeds})
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	if in.Lookup(addr("7.7.7.7")).Tor {
		t.Fatal("nothing downloaded yet")
	}
	set := func(m string) { mu.Lock(); mode = m; mu.Unlock() }

	in.Refresh(context.Background())
	if !in.Lookup(addr("7.7.7.7")).Tor {
		t.Fatal("feed should be live after refresh")
	}
	meta, err := os.ReadFile(filepath.Join(dir, "feeds", "tor_exits.meta.json"))
	if err != nil || !strings.Contains(string(meta), `"etag":"\"v1\""`) || !strings.Contains(string(meta), "fetchedAt") {
		t.Fatalf("meta file: %s %v", meta, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "feeds", "tor_exits.txt")); err != nil {
		t.Fatal(err)
	}

	for _, m := range []string{"junk", "500", "down"} {
		set(m)
		in.Refresh(context.Background())
		if !in.Lookup(addr("7.7.7.7")).Tor {
			t.Fatalf("mode %s: last good data lost", m)
		}
	}
	set("304")
	in.Refresh(context.Background())
	if gotINM != `"v1"` {
		t.Errorf("conditional request expected, If-None-Match=%q", gotINM)
	}
	if !in.Lookup(addr("7.7.7.7")).Tor {
		t.Fatal("304 must keep data")
	}

	// A corrupt file appearing on disk also keeps the previous parse.
	if err := os.WriteFile(filepath.Join(dir, "feeds", "tor_exits.txt"), []byte("garbage only\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	set("down")
	in.Refresh(context.Background())
	if !in.Lookup(addr("7.7.7.7")).Tor {
		t.Fatal("corrupt cache file must not wipe last good data")
	}
}

func TestRefreshPicksUpNewMMDB(t *testing.T) {
	dir := t.TempDir()
	in, err := ipintel.Load(context.Background(), ipintel.Options{DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	if in.Lookup(addr(ipinteltest.SwisscomIP)).ASN != 0 {
		t.Fatal("no mmdb yet")
	}
	ipinteltest.WriteDBs(t, dir, false)
	in.Refresh(context.Background())
	if in.Lookup(addr(ipinteltest.SwisscomIP)).ASN != 3303 {
		t.Fatal("mmdb should be picked up by refresh")
	}
	// A corrupt replacement keeps the previous reader.
	if err := os.WriteFile(filepath.Join(dir, "dbip-asn-lite.mmdb"), []byte("not an mmdb"), 0o644); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("windows cannot overwrite a mapped file: %v", err)
		}
		t.Fatal(err)
	}
	in.Refresh(context.Background())
	if in.Lookup(addr(ipinteltest.SwisscomIP)).ASN != 3303 {
		t.Fatal("corrupt mmdb must keep last good")
	}
}

func TestBackgroundRefresherStops(t *testing.T) {
	dir := t.TempDir()
	in, err := ipintel.Load(context.Background(), ipintel.Options{DataDir: dir, RefreshInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = in.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close hung")
	}
}

func TestLookupConcurrentWithRefresh(t *testing.T) {
	in := load(t, false, ipintel.Options{})
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					in.Lookup(addr(ipinteltest.AWSIP))
					in.VerifyAgent("googlebot", addr(ipinteltest.GoogleIP))
				}
			}
		}()
	}
	for i := 0; i < 20; i++ {
		in.Refresh(context.Background())
	}
	close(stop)
	wg.Wait()
}

// ---- benchmarks ----

func BenchmarkLookup(b *testing.B) {
	in := load(b, false, ipintel.Options{})
	ips := []netip.Addr{addr(ipinteltest.AWSIP), addr(ipinteltest.SwisscomIP), addr(ipinteltest.GoogleIPv6), addr("9.9.9.9"), addr(ipinteltest.NameHostingIP)}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = in.Lookup(ips[i%len(ips)])
	}
}

func BenchmarkLookupCity(b *testing.B) {
	in := load(b, true, ipintel.Options{})
	ips := []netip.Addr{addr(ipinteltest.AWSIP), addr(ipinteltest.SwisscomIP), addr(ipinteltest.GoogleIPv6)}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = in.Lookup(ips[i%len(ips)])
	}
}

// TestRealData runs against datasets downloaded by scripts/fetch-data.sh. It is
// opt-in (AB_TEST_DATA_DIR=./data) because it needs ~140 MB of files.
func TestRealData(t *testing.T) {
	dir := os.Getenv("AB_TEST_DATA_DIR")
	if dir == "" {
		t.Skip("set AB_TEST_DATA_DIR to run against real DB-IP/feed data")
	}
	in, err := ipintel.Load(context.Background(), ipintel.Options{DataDir: dir, Resolver: &fakeResolver{}})
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	g := in.Lookup(addr("8.8.8.8"))
	if g.ASN != 15169 || g.Country != "US" || g.Class != "datacenter" {
		t.Errorf("8.8.8.8: %+v", g)
	}
	if c := in.Lookup(addr("1.1.1.1")); c.ASN != 13335 {
		t.Errorf("1.1.1.1: %+v", c)
	}
	if v, _ := in.VerifyAgent("googlebot", addr("66.249.66.1")); v != ipintel.AgentVerified {
		t.Errorf("googlebot real range: %v", v)
	}
	if v, _ := in.VerifyAgent("googlebot", addr("3.5.140.1")); v != ipintel.AgentUnverified {
		t.Errorf("googlebot from aws: %v", v)
	}
	if in.Lookup(addr("3.5.140.1")).Class != "datacenter" {
		t.Errorf("aws range must be datacenter")
	}
	t.Logf("8.8.8.8 -> %+v", g)
}

func BenchmarkLookupRealData(b *testing.B) {
	dir := os.Getenv("AB_TEST_DATA_DIR")
	if dir == "" {
		b.Skip("set AB_TEST_DATA_DIR")
	}
	in, _ := ipintel.Load(context.Background(), ipintel.Options{DataDir: dir, Resolver: &fakeResolver{}})
	defer in.Close()
	ips := []netip.Addr{addr("8.8.8.8"), addr("85.1.2.3"), addr("3.5.140.1"), addr("2a00:1450:4001::1"), addr("93.184.216.34"), addr("185.220.101.1")}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = in.Lookup(ips[i%len(ips)])
	}
}
