package l2http

import (
	"context"
	"strings"
	"testing"

	"antibot/decision/fingerprint/h2fp"
	"antibot/decision/fingerprint/h2fp/h2fptest"
	"antibot/decision/signal"
)

const (
	uaChromeWin = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
	uaChromeAnd = "Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36"
	uaWebViewAn = "Mozilla/5.0 (Linux; Android 13; Pixel 7 Build/TQ3A.230901.001; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/124.0.0.0 Mobile Safari/537.36"
	uaFirefox   = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0"
	uaSafariMac = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15"
	uaSafariIOS = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1"
	uaInstaIOS  = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/21E219 Instagram 330.0.0.20.113 (iPhone14,5; iOS 17_4; en_US; en-US; scale=3.00; 1170x2532; 123456789)"
	uaFBIOS     = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/21E219 [FBAN/FBIOS;FBAV/450.0.0.38.108;FBBV/123;FBDV/iPhone14,5;FBMD/iPhone;FBSN/iOS;FBSV/17.4;FBLC/en_US;FBOP/5]"
	uaTikTokIOS = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 musical_ly_33.1.0 BytedanceWebview/d8a21c6"
)

func h(kv ...string) []signal.Header {
	var out []signal.Header
	for i := 0; i < len(kv); i += 2 {
		out = append(out, signal.Header{Name: kv[i], Value: kv[i+1]})
	}
	return out
}

const chBrands = `"Chromium";v="124", "Google Chrome";v="124", "Not-A.Brand";v="99"`

func chromeHeaders(ua, platform, mobile string) []signal.Header {
	return h("sec-ch-ua", chBrands, "sec-ch-ua-mobile", mobile, "sec-ch-ua-platform", platform,
		"upgrade-insecure-requests", "1", "user-agent", ua,
		"accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
		"sec-fetch-site", "none", "sec-fetch-mode", "navigate", "sec-fetch-user", "?1", "sec-fetch-dest", "document",
		"accept-encoding", "gzip, deflate, br, zstd", "accept-language", "en-US,en;q=0.9", "priority", "u=0, i")
}

func firefoxHeaders() []signal.Header {
	return h("user-agent", uaFirefox, "accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
		"accept-language", "en-US,en;q=0.5", "accept-encoding", "gzip, deflate, br, zstd", "upgrade-insecure-requests", "1",
		"sec-fetch-dest", "document", "sec-fetch-mode", "navigate", "sec-fetch-site", "none", "sec-fetch-user", "?1", "priority", "u=0, i", "te", "trailers")
}

func safariHeaders(ua string) []signal.Header {
	return h("sec-fetch-dest", "document", "user-agent", ua, "accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
		"sec-fetch-site", "none", "sec-fetch-mode", "navigate", "accept-language", "en-US,en;q=0.9", "priority", "u=0, i", "accept-encoding", "gzip, deflate, br")
}

func rcOf(ua string, hs []signal.Header) *signal.RequestContext {
	return &signal.RequestContext{Method: "GET", Proto: "HTTP/2.0", UserAgent: ua, Headers: hs,
		TLS: &signal.TLSInfo{NegotiatedALPN: "h2"}}
}

func withCapture(t *testing.T, rc *signal.RequestContext, label string) *signal.RequestContext {
	t.Helper()
	c, err := h2fptest.Load(label)
	if err != nil {
		t.Fatal(err)
	}
	rc.H2 = c.H2()
	return rc
}

func collect(t *testing.T, rc *signal.RequestContext) map[string]signal.Signal {
	t.Helper()
	col := New(nil)
	sigs, err := col.Collect(context.Background(), rc)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]signal.Signal{}
	for _, s := range sigs {
		if _, dup := out[s.ID]; dup {
			t.Errorf("duplicate signal %s", s.ID)
		}
		out[s.ID] = s
	}
	return out
}

func points(sigs map[string]signal.Signal) float64 {
	w := map[string]float64{}
	for _, d := range defs {
		w[d.ID] = d.DefaultWeight
	}
	var p float64
	for id, s := range sigs {
		p += w[id] * s.Score * s.Confidence
	}
	return p
}

func ids(m map[string]signal.Signal) string {
	var s []string
	for k := range m {
		s = append(s, k)
	}
	return strings.Join(s, ",")
}

func TestDefsRegistered(t *testing.T) {
	col := New(nil)
	reg := signal.NewRegistry()
	if err := reg.Register(col.Defs()...); err != nil {
		t.Fatal(err)
	}
	if len(reg.All()) != 6 {
		t.Fatalf("want 6 defs, got %d", len(reg.All()))
	}
	for _, d := range reg.All() {
		if d.Description == "" || d.Layer != signal.LayerHTTP || !strings.HasPrefix(d.ID, "l2.") {
			t.Errorf("bad def %+v", d)
		}
	}
	if col.Name() != "l2http" || col.Layer() != signal.LayerHTTP {
		t.Error("name/layer")
	}
}

func TestAutomationToolUA(t *testing.T) {
	veto := []string{"", "curl/8.4.0", "Wget/1.21.4", "python-requests/2.31.0", "Python-urllib/3.11", "aiohttp/3.9.1",
		"python-httpx/0.28.1", "Go-http-client/2.0", "okhttp/4.12.0", "Java/17.0.2", "Apache-HttpClient/4.5.14 (Java/17)",
		"axios/1.6.2", "node-fetch/1.0 (+https://github.com/bitinn/node-fetch)", "undici", "got (https://github.com/sindresorhus/got)",
		"PostmanRuntime/7.36.0", "insomnia/8.4.5", "Scrapy/2.11 (+https://scrapy.org)", "libwww-perl/6.67", "Mechanize/2.0",
		"HTTrack 3.49", "Mozilla/5.0 zgrab/0.x", "Mozilla/5.0 (compatible; Nuclei - Open-source project)", "masscan/1.3", "node",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/124.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Unknown; Linux x86_64) AppleWebKit/538.1 (KHTML, like Gecko) PhantomJS/2.1.1 Safari/538.1"}
	for _, ua := range veto {
		got := collect(t, &signal.RequestContext{Method: "GET", UserAgent: ua})
		s, ok := got[IDAutomationTool]
		if !ok || s.Veto != signal.VetoBot {
			t.Errorf("UA %q: want VetoBot, got %v", ua, got)
			continue
		}
		wantCat := signal.CatAutomationTool
		if strings.Contains(ua, "Headless") || strings.Contains(ua, "Phantom") {
			wantCat = signal.CatHeadless
		}
		if s.Category != wantCat {
			t.Errorf("UA %q: category %q", ua, s.Category)
		}
	}
	none := []string{uaChromeWin, uaFirefox, uaSafariIOS, uaInstaIOS,
		"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
		"facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
		"Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)", "TelegramBot (like TwitterBot)",
		"Twitterbot/1.0", "WhatsApp/2.23.20.0", "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
		"Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)", "LinkedInBot/1.0 (compatible; Mozilla/5.0)"}
	for _, ua := range none {
		if got := collect(t, &signal.RequestContext{Method: "GET", UserAgent: ua}); got[IDAutomationTool].ID != "" {
			t.Errorf("UA %q must not fire the tool signal", ua)
		}
	}
}

// Real-client captures: tools trigger the tool veto; spoofed browsers trigger structural signals.
func TestCapturedToolClients(t *testing.T) {
	for label, ua := range map[string]string{"curl-http2": "", "node-fetch": "", "python-httpx": "", "go-x-net-http2": "",
		"playwright-chromium-headless": ""} {
		c, err := h2fptest.Load(label)
		if err != nil {
			t.Fatal(err)
		}
		_ = ua
		rc := &signal.RequestContext{Method: "GET", Proto: "HTTP/2.0", UserAgent: c.Client, Headers: c.Headers, H2: c.H2(), TLS: &signal.TLSInfo{}}
		got := collect(t, rc)
		if s := got[IDAutomationTool]; s.Veto != signal.VetoBot {
			t.Errorf("%s (UA %q): want tool veto, got %s", label, c.Client, ids(got))
		}
	}
}

func TestCapturedRealBrowsersAreClean(t *testing.T) {
	for _, label := range []string{"playwright-chromium-headed", "edge-host", "playwright-firefox"} {
		c, err := h2fptest.Load(label)
		if err != nil {
			t.Fatal(err)
		}
		rc := &signal.RequestContext{Method: "GET", Proto: "HTTP/2.0", UserAgent: c.Client, Headers: c.Headers, H2: c.H2(), TLS: &signal.TLSInfo{}}
		got := collect(t, rc)
		if len(got) != 0 {
			t.Errorf("%s: unexpected signals %s", label, ids(got))
		}
	}
}

func TestCapturedToolsSpoofingChrome(t *testing.T) {
	for _, label := range []string{"curl-http2", "node-fetch", "python-httpx", "go-x-net-http2"} {
		c, err := h2fptest.Load(label)
		if err != nil {
			t.Fatal(err)
		}
		rc := &signal.RequestContext{Method: "GET", Proto: "HTTP/2.0", UserAgent: uaChromeWin, Headers: c.Headers, H2: c.H2(), TLS: &signal.TLSInfo{}}
		got := collect(t, rc)
		for _, id := range []string{IDH2Mismatch, IDSecFetchMissing, IDCHInconsistent, IDAcceptAnomaly} {
			if _, ok := got[id]; !ok {
				t.Errorf("%s spoofing Chrome: missing %s (got %s)", label, id, ids(got))
			}
		}
		if p := points(got); p < 4 {
			t.Errorf("%s spoofing Chrome: only %.2f points", label, p)
		}
		if label == "node-fetch" {
			if _, ok := got[IDOrderMismatch]; !ok {
				t.Errorf("node-fetch headers should break the Chromium order: %s", ids(got))
			}
		}
	}
	// Chromium fixture claiming Firefox: h2 + order + client hints.
	c, _ := h2fptest.Load("playwright-chromium-headed")
	rc := &signal.RequestContext{Method: "GET", Proto: "HTTP/2.0", UserAgent: uaFirefox, Headers: c.Headers, H2: c.H2(), TLS: &signal.TLSInfo{}}
	got := collect(t, rc)
	for _, id := range []string{IDH2Mismatch, IDOrderMismatch, IDCHInconsistent} {
		if _, ok := got[id]; !ok {
			t.Errorf("chromium claiming firefox: missing %s (got %s)", id, ids(got))
		}
	}
}

func TestHeadlessChromeBrandVeto(t *testing.T) {
	hs := chromeHeaders(uaChromeWin, `"Windows"`, "?0")
	hs[0].Value = `"HeadlessChrome";v="124", "Chromium";v="124", "Not-A.Brand";v="99"`
	got := collect(t, rcOf(uaChromeWin, hs))
	s, ok := got[IDCHInconsistent]
	if !ok || s.Veto != signal.VetoBot || s.Category != signal.CatHeadless {
		t.Fatalf("want headless veto, got %+v", got)
	}
}

func TestSignalTables(t *testing.T) {
	chromeOK := func() []signal.Header { return chromeHeaders(uaChromeWin, `"Windows"`, "?0") }
	drop := func(hs []signal.Header, names ...string) []signal.Header {
		var out []signal.Header
	next:
		for _, x := range hs {
			for _, n := range names {
				if x.Name == n {
					continue next
				}
			}
			out = append(out, x)
		}
		return out
	}
	set := func(hs []signal.Header, name, val string) []signal.Header {
		out := append([]signal.Header(nil), hs...)
		for i := range out {
			if out[i].Name == name {
				out[i].Value = val
			}
		}
		return out
	}
	swapFirstTwo := func(hs []signal.Header) []signal.Header {
		out := append([]signal.Header(nil), hs...)
		// move accept-language before user-agent
		var li, ui int
		for i, x := range out {
			if x.Name == "accept-language" {
				li = i
			}
			if x.Name == "user-agent" {
				ui = i
			}
		}
		out[li], out[ui] = out[ui], out[li]
		return out
	}

	cases := []struct {
		name  string
		rc    *signal.RequestContext
		want  []string // exact signal set
		minSc float64  // minimal score of the first wanted signal
	}{
		{"chrome clean", rcOf(uaChromeWin, chromeOK()), nil, 0},
		{"firefox clean", rcOf(uaFirefox, firefoxHeaders()), nil, 0},
		{"safari mac clean", rcOf(uaSafariMac, safariHeaders(uaSafariMac)), nil, 0},
		{"safari ios clean", rcOf(uaSafariIOS, safariHeaders(uaSafariIOS)), nil, 0},
		{"chrome android clean", rcOf(uaChromeAnd, chromeHeaders(uaChromeAnd, `"Android"`, "?1")), nil, 0},

		{"order: swapped", rcOf(uaChromeWin, swapFirstTwo(chromeOK())), []string{IDOrderMismatch}, 1},
		{"order: optional omitted", rcOf(uaChromeWin, drop(chromeOK(), "priority", "sec-fetch-user", "upgrade-insecure-requests")), nil, 0},

		{"secfetch: all missing", rcOf(uaChromeWin, drop(chromeOK(), "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "sec-fetch-user")), []string{IDSecFetchMissing}, 1},
		{"secfetch: partial", rcOf(uaChromeWin, drop(chromeOK(), "sec-fetch-dest")), []string{IDSecFetchMissing}, 0.5},
		{"secfetch: cors on document", rcOf(uaChromeWin, set(chromeOK(), "sec-fetch-mode", "cors")), []string{IDSecFetchMissing}, 1},
		{"secfetch: navigate+empty dest", rcOf(uaChromeWin, set(chromeOK(), "sec-fetch-dest", "empty")), []string{IDSecFetchMissing}, 1},
		{"secfetch: plain http not judged", func() *signal.RequestContext {
			rc := rcOf(uaChromeWin, drop(chromeOK(), "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform"))
			rc.TLS, rc.H2, rc.Proto = nil, nil, "HTTP/1.1"
			return rc
		}(), nil, 0},
		{"secfetch: old chrome not judged", rcOf("Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/70.0.0.0 Safari/537.36",
			drop(chromeOK(), "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform")), nil, 0},
		{"secfetch: safari 16.0 not judged", rcOf(strings.Replace(uaSafariMac, "17.4", "16.0", 1), h("user-agent", "x", "accept", "text/html", "accept-language", "en", "accept-encoding", "gzip")), nil, 0},
		{"secfetch: safari 17 missing", rcOf(uaSafariMac, h("user-agent", uaSafariMac, "accept", "text/html", "accept-language", "en", "accept-encoding", "gzip")), []string{IDSecFetchMissing}, 1},
		{"secfetch: XHR not navigation", rcOf(uaChromeWin, append(drop(chromeOK(), "sec-fetch-mode", "sec-fetch-dest"), h("x-requested-with", "XMLHttpRequest", "sec-fetch-mode", "cors", "sec-fetch-dest", "empty")...)), nil, 0},
		{"non-GET skipped", func() *signal.RequestContext {
			rc := rcOf(uaChromeWin, nil)
			rc.Method = "POST"
			return rc
		}(), nil, 0},

		// T-027b: no hints at all with a full Sec-Fetch set = JavaScript-disabled Chromium: half score
		{"ch: none at all (JS-disabled Chromium)", rcOf(uaChromeWin, drop(chromeOK(), "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform")), []string{IDCHInconsistent}, 0.5},
		{"ch: partial hints keep the full score", rcOf(uaChromeWin, drop(chromeOK(), "sec-ch-ua-mobile")), []string{IDCHInconsistent}, 1},
		{"ch: none and no sec-fetch keep the full score", rcOf(uaChromeWin, drop(chromeOK(), "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "sec-fetch-user")), []string{IDCHInconsistent, IDSecFetchMissing}, 0.6},
		{"ch: platform mismatch", rcOf(uaChromeWin, chromeHeaders(uaChromeWin, `"Linux"`, "?0")), []string{IDCHInconsistent}, 1},
		{"ch: mobile flag vs desktop UA", rcOf(uaChromeWin, chromeHeaders(uaChromeWin, `"Windows"`, "?1")), []string{IDCHInconsistent}, 1},
		{"ch: desktop flag vs mobile UA", rcOf(uaChromeAnd, chromeHeaders(uaChromeAnd, `"Android"`, "?0")), []string{IDCHInconsistent}, 1},
		{"ch: brand version", rcOf(uaChromeWin, set(chromeOK(), "sec-ch-ua", `"Chromium";v="110", "Google Chrome";v="110"`)), []string{IDCHInconsistent}, 1},
		{"ch: sent by firefox", rcOf(uaFirefox, append(firefoxHeaders(), h("sec-ch-ua", chBrands)...)), []string{IDCHInconsistent}, 1},
		{"ch: android webview exempt", rcOf(uaWebViewAn, h("user-agent", uaWebViewAn, "accept", "text/html,*/*;q=0.8", "x-requested-with", "com.example.app",
			"sec-fetch-site", "none", "sec-fetch-mode", "navigate", "sec-fetch-dest", "document", "accept-encoding", "gzip, deflate", "accept-language", "en-US,en;q=0.9")), nil, 0},

		{"accept: */*", rcOf(uaChromeWin, set(chromeOK(), "accept", "*/*")), []string{IDAcceptAnomaly}, 0.7},
		{"accept: no language", rcOf(uaChromeWin, drop(chromeOK(), "accept-language")), []string{IDAcceptAnomaly}, 0.4},
		{"accept: no encoding", rcOf(uaChromeWin, drop(chromeOK(), "accept-encoding")), []string{IDAcceptAnomaly}, 0.4},
		{"accept: encoding without gzip", rcOf(uaChromeWin, set(chromeOK(), "accept-encoding", "identity")), []string{IDAcceptAnomaly}, 0.4},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := collect(t, c.rc)
			if len(got) != len(c.want) {
				t.Fatalf("want %v got %s", c.want, ids(got))
			}
			for _, id := range c.want {
				s, ok := got[id]
				if !ok {
					t.Fatalf("want %s got %s", id, ids(got))
				}
				if s.Score < c.minSc || s.Score > 1 || s.Confidence <= 0 || s.Confidence > 1 || s.Layer != signal.LayerHTTP || s.Detail == "" {
					t.Errorf("bad signal %+v", s)
				}
				if s.Veto != signal.VetoNone {
					t.Errorf("unexpected veto on %s", id)
				}
			}
		})
	}
}

func TestH2Signal(t *testing.T) {
	chrome := func() *signal.RequestContext {
		return withCapture(t, rcOf(uaChromeWin, chromeHeaders(uaChromeWin, `"Windows"`, "?0")), "playwright-chromium-headed")
	}
	if got := collect(t, chrome()); len(got) != 0 {
		t.Errorf("real chromium h2: %s", ids(got))
	}
	// Same headers over HTTP/1.1: no h2 evidence, no signal.
	rc := chrome()
	rc.H2, rc.Proto = nil, "HTTP/1.1"
	if got := collect(t, rc); len(got) != 0 {
		t.Errorf("h1: %s", ids(got))
	}
	// Chrome UA + Firefox framing -> full mismatch.
	rc = withCapture(t, rcOf(uaChromeWin, chromeHeaders(uaChromeWin, `"Windows"`, "?0")), "playwright-firefox")
	if s := collect(t, rc)[IDH2Mismatch]; s.Score != 1 {
		t.Errorf("want score 1, got %+v", s)
	}
	// Firefox UA + Chromium framing.
	rc = withCapture(t, rcOf(uaFirefox, firefoxHeaders()), "edge-host")
	if s := collect(t, rc)[IDH2Mismatch]; s.Score != 1 {
		t.Errorf("want score 1, got %+v", s)
	}
	// Browser-update-like window change: weak.
	rc = chrome()
	for i := range rc.H2.Frames {
		if rc.H2.Frames[i].Type == 4 {
			p := append([]byte(nil), rc.H2.Frames[i].Payload...)
			p[9] = 0x80 // INITIAL_WINDOW_SIZE value changes
			rc.H2.Frames[i].Payload = p
		}
	}
	if s := collect(t, rc)[IDH2Mismatch]; s.Score <= 0 || s.Score > 0.35 {
		t.Errorf("layout-only change should be weak, got %+v", s)
	}
	// Custom DB: claimed family without profile -> no signal.
	empty, err := h2fp.LoadProfileDB(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(empty).Collect(context.Background(), chrome()); err != nil {
		t.Fatal(err)
	}
}

// False-positive guardrails: legitimate-but-unusual clients stay <= 1.0 points.
func TestFalsePositiveGuardrails(t *testing.T) {
	proxyHdrs := func(hs []signal.Header) []signal.Header {
		return append([]signal.Header{{Name: "via", Value: "1.1 corp-proxy"}}, append(hs, h("x-forwarded-for", "10.0.0.1", "x-forwarded-proto", "https")...)...)
	}
	cases := []struct {
		name string
		rc   *signal.RequestContext
	}{
		{"instagram iOS", rcOf(uaInstaIOS, safariHeaders(uaInstaIOS))},
		{"facebook iOS", rcOf(uaFBIOS, safariHeaders(uaFBIOS))},
		{"tiktok iOS", rcOf(uaTikTokIOS, safariHeaders(uaTikTokIOS))},
		{"instagram iOS with h2 framing", withCapture(t, rcOf(uaInstaIOS, safariHeaders(uaInstaIOS)), "playwright-firefox")}, // placeholder replaced below
		{"android webview", rcOf(uaWebViewAn, h("user-agent", uaWebViewAn, "accept", "text/html,application/xhtml+xml,*/*;q=0.8", "x-requested-with", "com.facebook.katana",
			"sec-fetch-site", "none", "sec-fetch-mode", "navigate", "sec-fetch-dest", "document", "accept-encoding", "gzip, deflate", "accept-language", "en-US,en;q=0.9"))},
		{"brave (no brand, quirky list)", rcOf(uaChromeWin, func() []signal.Header {
			hs := chromeHeaders(uaChromeWin, `"Windows"`, "?0")
			hs[0].Value = `"Chromium";v="124", "Brave";v="124", "Not-A.Brand";v="99"`
			return hs
		}())},
		{"brave grease-only list", rcOf(uaChromeWin, func() []signal.Header {
			hs := chromeHeaders(uaChromeWin, `"Windows"`, "?0")
			hs[0].Value = `"Not-A.Brand";v="99", "Chromium";v="124"`
			return hs
		}())},
		{"firefox resistFingerprinting", rcOf("Mozilla/5.0 (Windows NT 10.0; rv:115.0) Gecko/20100101 Firefox/115.0", func() []signal.Header {
			hs := firefoxHeaders()
			hs[0].Value = "Mozilla/5.0 (Windows NT 10.0; rv:115.0) Gecko/20100101 Firefox/115.0"
			hs[2].Value = "en-US,en;q=0.5"
			return hs
		}())},
		{"corporate proxy chrome", rcOf(uaChromeWin, proxyHdrs(chromeHeaders(uaChromeWin, `"Windows"`, "?0")))},
		{"corporate proxy firefox", rcOf(uaFirefox, proxyHdrs(firefoxHeaders()))},
		{"corporate proxy safari", rcOf(uaSafariMac, proxyHdrs(safariHeaders(uaSafariMac)))},
		{"chrome iOS (WebKit)", rcOf("Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/124.0.6367.111 Mobile/15E148 Safari/604.1",
			safariHeaders("Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/124.0.6367.111 Mobile/15E148 Safari/604.1"))},
		{"plain-http dev localhost chrome", func() *signal.RequestContext {
			rc := rcOf(uaChromeWin, chromeHeaders(uaChromeWin, `"Windows"`, "?0"))
			rc.TLS, rc.H2, rc.Proto = nil, nil, "HTTP/1.1"
			return rc
		}()},
	}
	for _, c := range cases {
		if c.name == "instagram iOS with h2 framing" {
			// Real WKWebView framing is documented, not captured; use a profile-conformant synthetic frame set.
			c.rc.H2 = safariFrames()
		}
		got := collect(t, c.rc)
		if p := points(got); p > 1.0 {
			t.Errorf("%s: %.2f points from %s", c.name, p, ids(got))
		}
		for id, s := range got {
			if s.Veto != signal.VetoNone {
				t.Errorf("%s: veto from %s", c.name, id)
			}
		}
	}
}

func safariFrames() *signal.H2Info {
	return &signal.H2Info{
		PseudoHeaderOrder: []string{":method", ":scheme", ":path", ":authority"},
		Frames: []signal.H2Frame{
			{Type: 4, Payload: []byte{0, 2, 0, 0, 0, 0, 0, 3, 0, 0, 0, 100, 0, 4, 0, 0x20, 0, 0}},
			{Type: 8, Payload: []byte{0, 0x9f, 0, 0x01}},
			{Type: 1, Flags: 5, StreamID: 1},
		},
	}
}

func TestFingerprints(t *testing.T) {
	c, _ := h2fptest.Load("playwright-chromium-headed")
	rc := &signal.RequestContext{Headers: c.Headers, H2: c.H2()}
	a, b := Fingerprints(rc)
	if a != "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p" || len(b) != 12 {
		t.Errorf("got %q %q", a, b)
	}
	if b != h2fp.Hash(h2fp.HeaderOrder(c.Headers)) {
		t.Error("header fp must be Hash(HeaderOrder)")
	}
	a, b = Fingerprints(&signal.RequestContext{})
	if a != "" || b != "" {
		t.Errorf("empty rc: %q %q", a, b)
	}
	if a, b = Fingerprints(nil); a != "" || b != "" {
		t.Error("nil rc")
	}
}

func TestEnrichDeviceFallback(t *testing.T) {
	// Empty Device -> UA parsing; populated Device with in-app info is accepted.
	rc := rcOf(uaInstaIOS, safariHeaders(uaInstaIOS))
	rc.Enrich.Device = signal.DeviceInfo{Type: "mobile", OS: "ios", Browser: "safari", InApp: "instagram"}
	if got := collect(t, rc); points(got) > 1 {
		t.Errorf("%s", ids(got))
	}
	cl := claimOf(rcOf(uaInstaIOS, nil), strings.ToLower(uaInstaIOS))
	if cl.inApp != "instagram" || cl.family() != "safari-ios" || cl.engine != "webkit" {
		t.Errorf("claim %+v", cl)
	}
	// Enricher-flagged bot -> not judged as a browser.
	rc = rcOf(uaChromeWin, nil)
	rc.Enrich.Device.Type = "bot"
	if got := collect(t, rc); len(got) != 0 {
		t.Errorf("bot device judged: %s", ids(got))
	}
}

func TestContextCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := New(nil).Collect(ctx, rcOf(uaChromeWin, nil)); err == nil {
		t.Error("expected ctx error")
	}
}

func BenchmarkCollect(b *testing.B) {
	col := New(nil)
	c, _ := h2fptest.Load("playwright-chromium-headed")
	rc := &signal.RequestContext{Method: "GET", Proto: "HTTP/2.0", UserAgent: c.Client, Headers: c.Headers, H2: c.H2(), TLS: &signal.TLSInfo{}}
	ctx := context.Background()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := col.Collect(ctx, rc); err != nil {
			b.Fatal(err)
		}
	}
}

// T-050: HTTP/3 delivers headers as a map, so header order is not judged on h3.
func TestHeaderOrderNotJudgedOnH3(t *testing.T) {
	swapped := chromeHeaders(uaChromeWin, `"Windows"`, "?0")
	var li, ui int
	for i, x := range swapped {
		if x.Name == "accept-language" {
			li = i
		}
		if x.Name == "user-agent" {
			ui = i
		}
	}
	swapped[li], swapped[ui] = swapped[ui], swapped[li]
	if _, ok := collect(t, rcOf(uaChromeWin, swapped))[IDOrderMismatch]; !ok {
		t.Fatal("control: swapped order must mismatch on HTTP/1.1")
	}
	r := rcOf(uaChromeWin, swapped)
	r.Transport = "h3"
	if got := collect(t, r); len(got) != 0 {
		t.Fatalf("h3 request judged by header order: %s", ids(got))
	}
}
