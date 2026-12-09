package enrich_test

import (
	"context"
	"net/netip"
	"testing"

	"antibot/decision/enrich"
	"antibot/decision/ipintel"
	"antibot/decision/ipintel/ipinteltest"
	"antibot/decision/signal"
)

func newEnricher(tb testing.TB) signal.Enricher {
	tb.Helper()
	dir := tb.TempDir()
	ipinteltest.WriteDBs(tb, dir, true)
	ipinteltest.WriteFeeds(tb, dir)
	in, err := ipintel.Load(context.Background(), ipintel.Options{DataDir: dir})
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = in.Close() })
	return enrich.New(in)
}

func run(tb testing.TB, e signal.Enricher, ip, ua string, hdrs ...signal.Header) signal.Enrichment {
	tb.Helper()
	rc := &signal.RequestContext{UserAgent: ua, Headers: hdrs}
	if ip != "" {
		rc.ClientIP = netip.MustParseAddr(ip)
	}
	if err := e.Enrich(context.Background(), rc); err != nil {
		tb.Fatal(err)
	}
	return rc.Enrich
}

func TestEnrichGeoASN(t *testing.T) {
	e := newEnricher(t)
	cases := []struct {
		name, ip string
		want     signal.Enrichment
	}{
		{"swisscom", ipinteltest.SwisscomIP, signal.Enrichment{Country: "CH", Region: "Zurich", City: "Zurich", Timezone: "Europe/Zurich", ASN: 3303, ASOrg: "Swisscom (Schweiz) AG", ASNClass: "residential"}},
		{"aws", ipinteltest.AWSIP, signal.Enrichment{Country: "US", Region: "Virginia", City: "Ashburn", Timezone: "America/New_York", ASN: 16509, ASOrg: "Amazon.com, Inc.", ASNClass: "datacenter"}},
		{"private", ipinteltest.PrivateIP, signal.Enrichment{IsPrivate: true}},
		{"cgnat", ipinteltest.CGNATIP, signal.Enrichment{IsPrivate: true}},
		{"ula", ipinteltest.ULAIPv6, signal.Enrichment{IsPrivate: true}},
		{"unknown", "9.9.9.9", signal.Enrichment{ASNClass: "unknown"}},
	}
	for _, c := range cases {
		got := run(t, e, c.ip, "")
		got.Device = signal.DeviceInfo{}
		if got != c.want {
			t.Errorf("%s:\n got %+v\nwant %+v", c.name, got, c.want)
		}
	}
	// No client IP: only device is filled, no panic.
	if got := run(t, e, "", "curl/8.4.0"); got.ASN != 0 || got.IsPrivate {
		t.Errorf("no IP: %+v", got)
	}
}

func TestEnrichNilIntel(t *testing.T) {
	e := enrich.New(nil)
	got := run(t, e, "10.0.0.1", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
	if !got.IsPrivate || got.Device.Browser != "chrome" {
		t.Errorf("%+v", got)
	}
}

func TestDeviceParsing(t *testing.T) {
	e := newEnricher(t)
	type want struct{ typ, os, browser, inApp string }
	cases := []struct {
		name  string
		ua    string
		want  want
		major int // 0 = not asserted
	}{
		{"chrome windows", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36", want{"desktop", "windows", "chrome", ""}, 120},
		{"firefox linux", "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0", want{"desktop", "linux", "firefox", ""}, 121},
		{"safari macos", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15", want{"desktop", "macos", "safari", ""}, 17},
		{"edge windows", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.2210.91", want{"desktop", "windows", "edge", ""}, 120},
		{"ios safari", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Mobile/15E148 Safari/604.1", want{"mobile", "ios", "safari", ""}, 17},
		// Chrome/Firefox/Edge on iOS: brand is recorded, engine is always WebKit (Apple policy).
		{"ios chrome CriOS (WebKit engine)", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/119.0.6045.169 Mobile/15E148 Safari/604.1", want{"mobile", "ios", "chrome", ""}, 119},
		{"ios firefox FxiOS (WebKit engine)", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/120.0 Mobile/15E148 Safari/605.1.15", want{"mobile", "ios", "firefox", ""}, 120},
		{"ios edge EdgiOS (WebKit engine)", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 EdgiOS/119.0.2151.65 Mobile/15E148 Safari/605.1.15", want{"mobile", "ios", "edge", ""}, 119},
		{"ipad safari", "Mozilla/5.0 (iPad; CPU OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Mobile/15E148 Safari/604.1", want{"tablet", "ios", "safari", ""}, 17},
		{"android chrome", "Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36", want{"mobile", "android", "chrome", ""}, 120},
		{"android samsung", "Mozilla/5.0 (Linux; Android 13; SAMSUNG SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/23.0 Chrome/115.0.0.0 Mobile Safari/537.36", want{"mobile", "android", "samsung", ""}, 23},
		{"android webview", "Mozilla/5.0 (Linux; Android 12; SM-G991B Build/SP1A.210812.016; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/119.0.6045.163 Mobile Safari/537.36", want{"mobile", "android", "webview", "webview"}, 0},
		{"facebook android", "Mozilla/5.0 (Linux; Android 13; SM-A546B Build/TP1A.220624.014; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/120.0.6099.43 Mobile Safari/537.36 [FB_IAB/FB4A;FBAV/440.0.0.35.116;]", want{"mobile", "android", "webview", "facebook"}, 0},
		{"facebook ios", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/21B91 [FBAN/FBIOS;FBAV/441.0.0.38.112;FBBV/555555555;FBDV/iPhone14,2;FBMD/iPhone;FBSN/iOS;FBSV/17.1.1;FBSS/3;FBID/phone;FBLC/en_US;FBOP/5]", want{"mobile", "ios", "webview", "facebook"}, 0},
		{"messenger ios", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/21B74 [FBAN/MessengerForiOS;FBAV/440.0.0.0;FBBV/1;FBDV/iPhone14,5]", want{"mobile", "ios", "webview", "messenger"}, 0},
		{"instagram ios", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/21B74 Instagram 310.0.0.27.109 (iPhone14,5; iOS 17_1; en_US; en-US; scale=3.00; 1170x2532; 541234567)", want{"mobile", "ios", "webview", "instagram"}, 0},
		{"instagram android", "Mozilla/5.0 (Linux; Android 13; Pixel 7 Build/TQ3A.230901.001; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/119.0.6045.193 Mobile Safari/537.36 Instagram 311.0.0.32.118 Android (33/13; 420dpi; 1080x2210; Google/google; Pixel 7; panther; panther; en_US; 543210987)", want{"mobile", "android", "webview", "instagram"}, 0},
		{"tiktok android", "Mozilla/5.0 (Linux; Android 12; SM-G998B Build/SP1A.210812.016; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/117.0.0.0 Mobile Safari/537.36 trill_2023302030 JsSdk/1.0 NetType/WIFI Channel/googleplay AppName/musical_ly app_version/30.2.3 ByteLocale/en ByteFullLocale/en Region/US BytedanceWebview/d8a21c6", want{"mobile", "android", "webview", "tiktok"}, 0},
		{"tiktok ios", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 musical_ly_31.2.0 JsSdk/2.0 NetType/WIFI Channel/App Store ByteLocale/en Region/US", want{"mobile", "ios", "webview", "tiktok"}, 0},
		{"linkedin ios", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 LinkedInApp/9.30.1234", want{"mobile", "ios", "webview", "linkedin"}, 0},
		{"snapchat ios", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 Snapchat/12.60.0.40 (like Safari/8617.1.17.10.9, iPhone14,5; iOS 17.1; gzip)", want{"mobile", "ios", "webview", "snapchat"}, 0},
		{"line android", "Mozilla/5.0 (Linux; Android 13; SM-S908B Build/TP1A.220624.014; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/120.0.6099.43 Mobile Safari/537.36 Line/13.20.1/IAB", want{"mobile", "android", "webview", "line"}, 0},
		{"generic ios wkwebview", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148", want{"mobile", "ios", "webview", "webview"}, 0},
		{"googlebot", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", want{"bot", "other", "other", ""}, 0},
		{"empty ua", "", want{"unknown", "other", "other", ""}, 0},
	}
	if len(cases) < 15 {
		t.Fatal("need >= 15 UA strings")
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := run(t, e, ipinteltest.SwisscomIP, c.ua).Device
			got := want{d.Type, d.OS, d.Browser, d.InApp}
			if got != c.want {
				t.Errorf("got %+v want %+v (device %+v)", got, c.want, d)
			}
			if c.major != 0 && d.BrowserMajor != c.major {
				t.Errorf("major %d want %d (%q)", d.BrowserMajor, c.major, d.BrowserVersion)
			}
		})
	}
}

func TestClientHints(t *testing.T) {
	e := newEnricher(t)
	h := func(n, v string) signal.Header { return signal.Header{Name: n, Value: v} }
	// UA gives nothing; hints fill the gaps.
	d := run(t, e, "", "SomeUnknownAgent/1.0", h("Sec-CH-UA-Mobile", "?1"), h("Sec-CH-UA-Platform", `"Android"`)).Device
	if d.Type != "mobile" || d.OS != "android" {
		t.Errorf("hints should fill unknowns: %+v", d)
	}
	d = run(t, e, "", "SomeUnknownAgent/1.0", h("sec-ch-ua-mobile", "?0"), h("sec-ch-ua-platform", `"Windows"`)).Device
	if d.Type != "desktop" || d.OS != "windows" {
		t.Errorf("lowercase h2 names: %+v", d)
	}
	// UA wins over contradicting hints (the contradiction is another collector's signal).
	ua := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
	d = run(t, e, "", ua, h("Sec-CH-UA-Mobile", "?1"), h("Sec-CH-UA-Platform", `"Android"`)).Device
	if d.Type != "desktop" || d.OS != "windows" {
		t.Errorf("UA must not be overridden: %+v", d)
	}
}

func TestCacheKeyIncludesHints(t *testing.T) {
	e := newEnricher(t)
	h := func(n, v string) signal.Header { return signal.Header{Name: n, Value: v} }
	a := run(t, e, "", "SomeUnknownAgent/1.0", h("Sec-CH-UA-Platform", `"Android"`)).Device
	b := run(t, e, "", "SomeUnknownAgent/1.0").Device
	if a.OS != "android" || b.OS != "other" {
		t.Errorf("cache must be keyed by UA+CH: %+v vs %+v", a, b)
	}
}

func BenchmarkEnrichCacheHit(b *testing.B) {
	e := newEnricher(b)
	rc := &signal.RequestContext{
		ClientIP:  netip.MustParseAddr(ipinteltest.SwisscomIP),
		UserAgent: "Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36",
		Headers:   []signal.Header{{Name: "host", Value: "x"}, {Name: "accept", Value: "*/*"}, {Name: "sec-ch-ua-mobile", Value: "?1"}, {Name: "sec-ch-ua-platform", Value: `"Android"`}},
	}
	ctx := context.Background()
	_ = e.Enrich(ctx, rc)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = e.Enrich(ctx, rc)
	}
}

func BenchmarkEnrichCacheMiss(b *testing.B) {
	e := newEnricher(b)
	rc := &signal.RequestContext{ClientIP: netip.MustParseAddr(ipinteltest.SwisscomIP)}
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rc.UserAgent = "Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" + string(rune('0'+i%10)) + string(rune('0'+(i/10)%10)) + string(rune('0'+(i/100)%10)) + ".0.0.0 Mobile Safari/537.36"
		_ = e.Enrich(ctx, rc)
	}
}
