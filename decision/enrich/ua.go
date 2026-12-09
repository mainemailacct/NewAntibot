package enrich

import (
	"strings"

	"github.com/mileusna/useragent"

	"antibot/decision/signal"
)

// inAppTokens maps a case-sensitive UA token to the in-app browser name.
// Order matters: first match wins (Messenger/Instagram UAs also contain FB tokens).
var inAppTokens = []struct{ token, name string }{
	{"Instagram", "instagram"},
	{"FBAN/Messenger", "messenger"},
	{"FB_IAB/MESSENGER", "messenger"},
	{"FBAN", "facebook"},
	{"FBAV", "facebook"},
	{"FB_IAB", "facebook"},
	{"musical_ly", "tiktok"},
	{"BytedanceWebview", "tiktok"},
	{"TikTok", "tiktok"},
	{"LinkedInApp", "linkedin"},
	{"Snapchat", "snapchat"},
	{"Pinterest", "pinterest"},
	{"MicroMessenger", "wechat"},
	{"KAKAOTALK", "kakaotalk"},
	{" Line/", "line"},
	{"GSA/", "google_app"},
}

// parseUA derives DeviceInfo from a User-Agent string using
// github.com/mileusna/useragent (allocation-light, regex-free tokenizer,
// recognises CriOS/FxiOS/EdgiOS/EdgA/SamsungBrowser) plus in-app/WebView logic.
//
// Engine note: on iOS every browser (Chrome=CriOS, Firefox=FxiOS, Edge=EdgiOS,
// Opera=OPiOS) is mandated by Apple to use WebKit. Browser records the brand,
// not the engine; consumers needing the engine must treat OS=="ios" as WebKit.
func parseUA(ua string) signal.DeviceInfo {
	var d signal.DeviceInfo
	if ua == "" {
		d.Type, d.OS, d.Browser = "unknown", "other", "other"
		return d
	}
	p := useragent.Parse(ua)
	d.OS = mapOS(p.OS)
	d.OSVersion = p.OSVersion
	d.Browser = mapBrowser(p.Name)
	d.BrowserVersion = p.Version
	d.BrowserMajor = p.VersionNo.Major
	if d.BrowserMajor == 0 && p.Version != "" {
		d.BrowserMajor = atoiPrefix(p.Version)
	}
	switch {
	case p.Bot:
		d.Type = "bot"
	case p.Tablet:
		d.Type = "tablet"
	case p.Mobile:
		d.Type = "mobile"
	case p.Desktop:
		d.Type = "desktop"
	default:
		d.Type = "unknown"
	}

	for _, t := range inAppTokens {
		if strings.Contains(ua, t.token) {
			d.InApp = t.name
			break
		}
	}
	// Generic WebViews.
	androidWV := d.OS == "android" && strings.Contains(ua, "; wv)")
	// iOS WKWebView / SFSafariViewController-less embeds omit the "Safari/" token
	// that every real iOS browser (Safari, CriOS, FxiOS, EdgiOS) includes.
	iosWV := d.OS == "ios" && strings.Contains(ua, "AppleWebKit") && strings.Contains(ua, "Mobile/") &&
		!strings.Contains(ua, "Safari/")
	switch {
	case androidWV || iosWV:
		d.Browser = "webview"
		if d.InApp == "" {
			d.InApp = "webview"
		}
	case d.InApp != "":
		// In-app UAs on iOS lack "Safari/" (handled above); on Android they
		// carry "; wv)". Anything else with a known app token is still in-app.
		d.Browser = "webview"
	}
	return d
}

func mapOS(os string) string {
	switch os {
	case useragent.Windows, useragent.WindowsPhone, useragent.WindowsNT, useragent.WindowsPhoneOS:
		return "windows"
	case useragent.Android:
		return "android"
	case useragent.MacOS:
		return "macos"
	case useragent.IOS:
		return "ios"
	case useragent.Linux, useragent.FreeBSD:
		return "linux"
	case useragent.ChromeOS, useragent.CrOS:
		return "chromeos"
	}
	return "other"
}

func mapBrowser(name string) string {
	switch name {
	case useragent.Chrome, useragent.HeadlessChrome:
		return "chrome"
	case useragent.Edge:
		return "edge"
	case useragent.Firefox:
		return "firefox"
	case useragent.Safari, useragent.MobileSafari:
		return "safari"
	case useragent.Opera, useragent.OperaMini, useragent.OperaTouch:
		return "opera"
	case useragent.SamsungBrowser:
		return "samsung"
	}
	return "other"
}

func atoiPrefix(s string) int {
	n := 0
	for i := 0; i < len(s) && s[i] >= '0' && s[i] <= '9'; i++ {
		n = n*10 + int(s[i]-'0')
	}
	return n
}

// applyClientHints fills gaps in d from Sec-CH-UA-Mobile / Sec-CH-UA-Platform.
// It never overrides what the UA string already established: contradictions
// between UA and Client Hints are a detection signal for other collectors.
func applyClientHints(d *signal.DeviceInfo, mobile, platform string) {
	if platform != "" && (d.OS == "other" || d.OS == "") {
		switch strings.ToLower(strings.Trim(platform, `" `)) {
		case "android":
			d.OS = "android"
		case "ios":
			d.OS = "ios"
		case "windows":
			d.OS = "windows"
		case "macos":
			d.OS = "macos"
		case "linux":
			d.OS = "linux"
		case "chrome os", "chromeos":
			d.OS = "chromeos"
		}
	}
	if d.Type == "unknown" {
		switch mobile {
		case "?1":
			d.Type = "mobile"
		case "?0":
			if d.OS != "android" && d.OS != "ios" {
				d.Type = "desktop"
			}
		}
	}
}
