package l2http

import (
	"strconv"
	"strings"

	"antibot/decision/signal"
)

// claim is what the request says about its client, derived from
// rc.Enrich.Device with a minimal UA parse as fallback.
type claim struct {
	engine  string // "blink" | "gecko" | "webkit" | ""
	browser string // "chrome"|"edge"|"firefox"|"safari"|"opera"|"samsung"|"webview"|"other"|""
	os      string // "ios"|"android"|"windows"|"macos"|"linux"|"chromeos"|""
	major   int    // browser major version (Chrome/NNN, Firefox/NNN, Version/NNN), 0 unknown
	ver     int    // webkit: major*100+minor of iOS (UA "OS 17_2") or Safari (Version/16.4); 0 unknown
	mobile  bool   // UA claims a phone ("Mobile" token / iPhone)
	webview bool   // Android WebView ("; wv)")
	inApp   string // in-app browser name, "" if none
	crawler bool   // declared crawler / link preview / bot: skip browser-consistency checks
}

func (c *claim) isBrowser() bool { return c.engine != "" && !c.crawler }

// crawlerTokens identify declared crawlers and link-preview fetchers; those are
// verified by L1 (agent verification), never judged by browser-consistency checks.
var crawlerTokens = []string{
	"bot", "spider", "crawler", "slurp", "facebookexternalhit", "facebot", "preview",
	"whatsapp", "skypeuripreview", "embedly", "pinterest", "vkshare", "quora link",
	"bingpreview", "linkedinbot", "discordbot", "yandex", "baiduspider", "duckduck",
	"applebot", "ia_archiver", "mediapartners", "adsbot", "feedfetcher", "google-read-aloud",
	"chrome-lighthouse", "pagespeed", "w3c_validator", "feedly", "flipboard", "redditbot",
}

func containsFold(s, lowerSub string) bool {
	n := len(lowerSub)
	for i := 0; i+n <= len(s); i++ {
		j := 0
		for ; j < n; j++ {
			c := s[i+j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != lowerSub[j] {
				break
			}
		}
		if j == n {
			return true
		}
	}
	return false
}

func isCrawlerUA(lower string) bool {
	for _, t := range crawlerTokens {
		if strings.Contains(lower, t) {
			return true
		}
	}
	return false
}

// versionAfter parses the integer after token (e.g. "Chrome/") in ua.
func versionAfter(ua, token string) int {
	maj, _ := versionMM(ua, token)
	return maj
}

// versionMM parses "N.M" or "N_M" after token.
func versionMM(ua, token string) (maj, min int) {
	i := strings.Index(ua, token)
	if i < 0 {
		return 0, 0
	}
	i += len(token)
	for ; i < len(ua) && ua[i] >= '0' && ua[i] <= '9'; i++ {
		maj = maj*10 + int(ua[i]-'0')
		if maj > 100000 {
			return 0, 0
		}
	}
	if i < len(ua) && (ua[i] == '.' || ua[i] == '_') {
		for i++; i < len(ua) && ua[i] >= '0' && ua[i] <= '9'; i++ {
			min = min*10 + int(ua[i]-'0')
			if min > 100000 {
				return maj, 0
			}
		}
	}
	return maj, min
}

// claimOf builds the claim for rc. The UA is always parsed (cheap); Device from
// the enricher refines or overrides browser/OS/version when it is populated.
func claimOf(rc *signal.RequestContext, lower string) claim {
	ua := rc.UserAgent
	var c claim
	c.crawler = rc.Enrich.Device.Type == "bot" || isCrawlerUA(lower)

	switch {
	case strings.Contains(ua, "iPhone"), strings.Contains(ua, "iPad"), strings.Contains(ua, "iPod"):
		c.os = "ios"
	case strings.Contains(ua, "Android"):
		c.os = "android"
	case strings.Contains(ua, "CrOS"):
		c.os = "chromeos"
	case strings.Contains(ua, "Windows"):
		c.os = "windows"
	case strings.Contains(ua, "Macintosh"), strings.Contains(ua, "Mac OS X"):
		c.os = "macos"
	case strings.Contains(ua, "Linux"), strings.Contains(ua, "X11"):
		c.os = "linux"
	}
	c.mobile = strings.Contains(ua, "Mobile") || strings.Contains(ua, "iPhone")

	switch {
	case !strings.HasPrefix(ua, "Mozilla/"):
		// Not a browser-style UA (curl/..., python-requests/...). Opera Presto
		// ("Opera/9.80") is long dead and treated as unknown.
	case c.os == "ios":
		// All iOS browsers and in-app web views are WebKit (WKWebView).
		c.engine = "webkit"
		c.browser = "safari"
		switch {
		case strings.Contains(ua, "CriOS/"):
			c.browser, c.major = "chrome", versionAfter(ua, "CriOS/")
		case strings.Contains(ua, "FxiOS/"):
			c.browser, c.major = "firefox", versionAfter(ua, "FxiOS/")
		case strings.Contains(ua, "EdgiOS/"):
			c.browser, c.major = "edge", versionAfter(ua, "EdgiOS/")
		default:
			c.major = versionAfter(ua, "Version/")
		}
		if maj, min := versionMM(ua, "OS "); maj > 0 {
			c.ver = maj*100 + min
		}
		c.inApp = iosInApp(ua)
	case strings.Contains(ua, "Firefox/") && !strings.Contains(ua, "Seamonkey"):
		c.engine, c.browser, c.major = "gecko", "firefox", versionAfter(ua, "Firefox/")
	case strings.Contains(ua, "Chrome/") || strings.Contains(ua, "Chromium/"):
		c.engine, c.browser, c.major = "blink", "chrome", versionAfter(ua, "Chrome/")
		switch {
		case strings.Contains(ua, "Edg/"), strings.Contains(ua, "EdgA/"):
			c.browser = "edge"
		case strings.Contains(ua, "OPR/"):
			c.browser = "opera"
		case strings.Contains(ua, "SamsungBrowser/"):
			c.browser = "samsung"
		}
		if c.os == "android" && strings.Contains(ua, "; wv)") {
			c.webview, c.browser = true, "webview"
		}
	case strings.Contains(ua, "Safari/") && strings.Contains(ua, "Version/"):
		c.engine, c.browser = "webkit", "safari"
		maj, min := versionMM(ua, "Version/")
		c.major, c.ver = maj, maj*100+min
	}

	// The enricher may know about in-app browsers better than our small table.
	if c.engine != "" && rc.Enrich.Device.InApp != "" {
		c.inApp = rc.Enrich.Device.InApp
	}
	if c.engine == "blink" && c.os == "android" && rc.Enrich.Device.Browser == "webview" {
		c.webview, c.browser = true, "webview"
	}
	return c
}

func iosInApp(ua string) string {
	for _, t := range [...]struct{ tok, name string }{
		{"Instagram", "instagram"}, {"FBAN", "facebook"}, {"FBAV", "facebook"}, {"FB_IAB", "facebook"},
		{"musical_ly", "tiktok"}, {"BytedanceWebview", "tiktok"}, {"TikTok", "tiktok"},
		{"LinkedInApp", "linkedin"}, {"Snapchat", "snapchat"}, {"Line/", "line"}, {"Twitter", "twitter"},
	} {
		if strings.Contains(ua, t.tok) {
			return t.name
		}
	}
	// WKWebView without the "Safari/" token and a Version/ token.
	if !strings.Contains(ua, "Safari/") && strings.Contains(ua, "Mobile/") {
		return "webview"
	}
	return ""
}

// family maps a claim to the profile family name, or "".
func (c *claim) family() string {
	switch c.engine {
	case "gecko":
		return "firefox"
	case "webkit":
		if c.os == "ios" {
			return "safari-ios"
		}
		return "safari-macos"
	case "blink":
		switch {
		case c.webview:
			return "webview-android"
		case c.os == "android":
			return "chromium-android"
		default:
			return "chromium-desktop"
		}
	}
	return ""
}

// supportsSecFetch reports whether the claimed browser sends Sec-Fetch-* on
// navigations: Chromium >= 80, Firefox >= 90, Safari >= 16.4 (iOS: OS >= 16.4).
// Unknown versions return false (be conservative).
func (c *claim) supportsSecFetch() bool {
	switch c.engine {
	case "blink":
		return c.major >= 80
	case "gecko":
		return c.major >= 90
	case "webkit":
		return c.ver >= 1604
	}
	return false
}

func itoa(n int) string { return strconv.Itoa(n) }
