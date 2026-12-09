package l3browser

import (
	"strings"

	"antibot/decision/signal"
)

// browserInfo is what the headless rules need to know about the claimed browser.
type browserInfo struct {
	chromium bool // Chrome / Edge / Opera family on a full browser (not WebView, not iOS)
	firefox  bool // the UA claims Firefox (desktop or iOS): the l3.cdp console-timing probe is meaningless there (T-064b)
	webview  bool // WebView or in-app browser
	desktop  bool
	mobile   bool
}

// browserOf derives the claimed browser from rc.Enrich.Device and, when the
// enricher left it empty, from the User-Agent.
func browserOf(rc *signal.RequestContext) browserInfo {
	d := rc.Enrich.Device
	b, os, typ, inapp := d.Browser, d.OS, d.Type, d.InApp
	if b == "" {
		ua := rc.UserAgent
		if ua == "" && rc.Sensor != nil && rc.Sensor.L5 != nil {
			ua = rc.Sensor.L5.UA
		}
		b, os, typ, inapp = sniff(ua)
	}
	bi := browserInfo{
		webview: b == "webview" || inapp != "",
		desktop: typ == "desktop",
		mobile:  typ == "mobile" || typ == "tablet",
	}
	bi.firefox = b == "firefox"
	bi.chromium = (b == "chrome" || b == "edge" || b == "opera") && !bi.webview && os != "ios"
	return bi
}

func sniff(ua string) (browser, os, typ, inapp string) {
	switch {
	case strings.Contains(ua, "iPhone"), strings.Contains(ua, "iPad"):
		os, typ = "ios", "mobile"
	case strings.Contains(ua, "Android"):
		os, typ = "android", "mobile"
	case strings.Contains(ua, "Windows"), strings.Contains(ua, "Macintosh"), strings.Contains(ua, "Linux"), strings.Contains(ua, "CrOS"):
		os, typ = "other", "desktop"
	}
	switch {
	case strings.Contains(ua, "FBAN"), strings.Contains(ua, "FBAV"), strings.Contains(ua, "Instagram"), strings.Contains(ua, "; wv)"), strings.Contains(ua, "Line/"), strings.Contains(ua, "TikTok"), strings.Contains(ua, "musical_ly"):
		return "webview", os, typ, "app"
	case strings.Contains(ua, "Firefox/"), strings.Contains(ua, "FxiOS"):
		return "firefox", os, typ, ""
	case strings.Contains(ua, "SamsungBrowser"):
		return "samsung", os, typ, ""
	case strings.Contains(ua, "Edg/"), strings.Contains(ua, "EdgA/"), strings.Contains(ua, "EdgiOS"):
		return "edge", os, typ, ""
	case strings.Contains(ua, "Chrome/"), strings.Contains(ua, "CriOS"):
		return "chrome", os, typ, ""
	case strings.Contains(ua, "Safari/"):
		return "safari", os, typ, ""
	}
	return "", os, typ, ""
}

// headless scores the headless artefacts (at least two independent ones required, see below) for the claimed browser; each rule only
// applies where a real browser of that kind always behaves the other way.
//
//   - window.chrome missing: only expected on full Chromium-family browsers (not
//     Safari/iOS/Firefox, not Android WebView or in-app browsers).
//   - zero plugins and mime types: real desktop Chrome/Edge ship the PDF viewer
//     (5 plugins); mobile browsers, Firefox and Safari legitimately have none.
//     Weak, because users can disable the built-in PDF viewer.
//   - Notification.permission "denied" while permissions.query says "prompt":
//     the classic headless-Chromium contradiction; a user who blocked
//     notifications gets "denied" from both.
//   - outerWidth/outerHeight both 0: headless or detached window; skipped for
//     WebViews, where outer metrics are routinely 0.
func headless(h *signal.SensorHeadless, b browserInfo) (float64, string) {
	if h == nil || b.webview {
		return 0, ""
	}
	var score float64
	var why []string
	n := 0 // independent artefacts seen
	if b.chromium {
		if h.ChromeObj != nil && !*h.ChromeObj {
			score += 0.45
			n++
			why = append(why, "no window.chrome")
		}
		if b.desktop && h.Plugins != nil && h.MimeTypes != nil && *h.Plugins == 0 && *h.MimeTypes == 0 {
			score += 0.3
			n++
			why = append(why, "no plugins")
		}
		if h.PermNotif == "denied" && h.PermQuery == "prompt" {
			score += 0.5
			n++
			why = append(why, "permission contradiction")
		}
		if h.OuterZero != nil && *h.OuterZero && !b.mobile {
			score += 0.45
			n++
			why = append(why, "outer size 0")
		}
	}
	// A single artefact is never enough (T-027b): a cold-started normal browser can show one transient value
	// (outer size 0 before the window is laid out, the PDF viewer plugin list not yet filled, a permission query racing
	// the first paint); automated headless Chromium shows at least two together.
	if n < 2 {
		return 0, ""
	}
	if score > 1 {
		score = 1
	}
	return score, strings.Join(why, "+")
}
