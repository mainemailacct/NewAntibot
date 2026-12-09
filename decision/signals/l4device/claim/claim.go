// Package claim derives, from a User-Agent string, what a client claims to be
// (OS, engine, phone/tablet). It is shared by the L4 device and L5 consistency
// collectors and is allocation-free.
package claim

import "strings"

// OS values of Claim.OS.
const (
	Windows  = "windows"
	MacOS    = "macos"
	IOS      = "ios"
	Android  = "android"
	Linux    = "linux"
	ChromeOS = "chromeos"
)

// Engine values of Claim.Engine.
const (
	Blink  = "blink"
	Gecko  = "gecko"
	WebKit = "webkit"
)

// Claim is what a User-Agent says about its client.
type Claim struct {
	OS     string // see the OS constants; "" when unknown
	Engine string // see the Engine constants; "" when not a browser UA
	Phone  bool   // phone form factor (iPhone/iPod or Android "Mobile")
	Tablet bool   // iPad or Android without "Mobile"
	Safari bool   // genuine Apple Safari UA ("Version/x Safari/y", not Chromium based)
	WebV   bool   // Android WebView ("; wv)") or iOS in-app WebKit without Safari token
}

// Desktop reports a desktop OS claim.
func (c Claim) Desktop() bool {
	return c.OS == Windows || c.OS == MacOS || c.OS == Linux || c.OS == ChromeOS
}

// Parse analyses ua. An empty ua yields the zero Claim.
func Parse(ua string) Claim {
	var c Claim
	if ua == "" {
		return c
	}
	switch {
	case strings.Contains(ua, "iPhone") || strings.Contains(ua, "iPod"):
		c.OS, c.Phone = IOS, true
	case strings.Contains(ua, "iPad"):
		c.OS, c.Tablet = IOS, true
	case strings.Contains(ua, "Android"):
		c.OS = Android
		if strings.Contains(ua, "Mobile") {
			c.Phone = true
		} else {
			c.Tablet = true
		}
	case strings.Contains(ua, "Windows"):
		c.OS = Windows
	case strings.Contains(ua, "CrOS"):
		c.OS = ChromeOS
	case strings.Contains(ua, "Macintosh") || strings.Contains(ua, "Mac OS X"):
		c.OS = MacOS
	case strings.Contains(ua, "Linux") || strings.Contains(ua, "X11"):
		c.OS = Linux
	}
	chromium := strings.Contains(ua, "Chrome/") || strings.Contains(ua, "Chromium/") || strings.Contains(ua, "CriOS/") ||
		strings.Contains(ua, "EdgA/") || strings.Contains(ua, "Edg/") || strings.Contains(ua, "EdgiOS/") ||
		strings.Contains(ua, "OPR/") || strings.Contains(ua, "SamsungBrowser/") || strings.Contains(ua, "; wv)")
	switch {
	case strings.Contains(ua, "Firefox/") || strings.Contains(ua, "FxiOS/"):
		c.Engine = Gecko
		if c.OS == IOS {
			c.Engine = WebKit
		}
	case c.OS == IOS && strings.Contains(ua, "AppleWebKit/"):
		c.Engine = WebKit // every iOS browser is WebKit
		c.Safari = !strings.Contains(ua, "CriOS/") && !strings.Contains(ua, "EdgiOS/") && strings.Contains(ua, "Version/") && strings.Contains(ua, "Safari/")
		c.WebV = !strings.Contains(ua, "Safari/")
	case chromium:
		c.Engine = Blink
		c.WebV = strings.Contains(ua, "; wv)")
	case strings.Contains(ua, "AppleWebKit/"):
		c.Engine = WebKit
		c.Safari = strings.Contains(ua, "Version/") && strings.Contains(ua, "Safari/")
		c.WebV = !strings.Contains(ua, "Safari/")
	case strings.Contains(ua, "Gecko/"):
		c.Engine = Gecko
	}
	return c
}

// ContainsFold reports whether s contains lowerSub (which must be lower case),
// ignoring ASCII case, without allocating.
func ContainsFold(s, lowerSub string) bool {
	n := len(lowerSub)
	for i := 0; i+n <= len(s); i++ {
		j := 0
		for ; j < n; j++ {
			ch := s[i+j]
			if ch >= 'A' && ch <= 'Z' {
				ch += 'a' - 'A'
			}
			if ch != lowerSub[j] {
				break
			}
		}
		if j == n {
			return true
		}
	}
	return false
}
