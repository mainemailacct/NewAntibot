package devtest

import (
	"net/netip"

	"antibot/decision/signal"
)

func desktopHW(l4 *signal.SensorL4, platform string, cores int, mem float64, renderer string) {
	l4.HW = &signal.SensorHW{Cores: P(cores), Touch: P(0), Platform: platform}
	if mem > 0 {
		l4.HW.Mem = P(mem)
	}
	l4.Screen = &signal.SensorScreen{W: P(1920), H: P(1080), AW: P(1920), AH: P(1032), DPR: P(1.0), CD: P(24), IW: P(1440), IH: P(900), OW: P(1456), OH: P(1000)}
	l4.WebGL = &signal.SensorWebGL{Vendor: "Google Inc. (Intel)", Renderer: renderer, Ext: P(34)}
	l4.Canvas = &signal.SensorCanvas{H: "9f2c", Noise: P(false)}
	l4.MQ = &signal.SensorMQ{Pointer: "fine", Hover: P(true)}
}

func mobileHW(l4 *signal.SensorL4, platform string, cores, touch int, dpr float64, w, h int, renderer string) {
	l4.HW = &signal.SensorHW{Cores: P(cores), Touch: P(touch), Platform: platform}
	l4.Screen = &signal.SensorScreen{W: P(w), H: P(h), AW: P(w), AH: P(h), DPR: P(dpr), CD: P(24), IW: P(w), IH: P(h - 180)}
	vendor := "Google Inc. (ARM)"
	if renderer == "Apple GPU" {
		vendor = "Apple Inc."
	}
	l4.WebGL = &signal.SensorWebGL{Vendor: vendor, Renderer: renderer}
	l4.MQ = &signal.SensorMQ{Pointer: "coarse", Hover: P(false)}
}

func chromeWin() *signal.RequestContext {
	br := Brand("131", "Chromium", "Google Chrome")
	rc := New(ChromeWinUA, []string{"de-CH", "de", "en"}, CHHeaders(br, false, "Windows"))
	desktopHW(rc.Sensor.L4, "Win32", 8, 8, "ANGLE (Intel, Intel(R) UHD Graphics 630 (0x00003E92) Direct3D11 vs_5_0 ps_5_0, D3D11)")
	rc.Sensor.L4.Fonts = &signal.SensorFonts{H: "f", N: P(len(WinFonts)), Found: WinFonts}
	rc.Sensor.L4.WebRTC = &signal.SensorWebRTC{Done: P(true), PublicIPs: []string{"203.0.113.7"}, HasLocal: P(true)}
	rc.Sensor.L5.UAData = &signal.SensorUAData{Brands: br, Mobile: P(false), Platform: "Windows"}
	rc.Sensor.L5.RTT = []float64{21.4, 19.8, 20.3}
	rc.Sensor.L4.HW.Battery = P(true)
	return rc
}

func mut(rc *signal.RequestContext, f func(rc *signal.RequestContext)) *signal.RequestContext {
	f(rc)
	return rc
}

func setIP(rc *signal.RequestContext, ip string) { rc.ClientIP = netip.MustParseAddr(ip) }

// Humans is the false-positive guardrail set: real visitors who must never
// reach the balanced Challenge band on L4+L5 evidence alone.
func Humans() []Case {
	var out []Case
	add := func(name string, rc *signal.RequestContext) { out = append(out, Case{Name: name, RC: rc}) }

	add("chrome-windows", chromeWin())

	add("edge-windows", mut(chromeWin(), func(rc *signal.RequestContext) {
		ua := ChromeWinUA + " Edg/131.0.0.0"
		br := Brand("131", "Chromium", "Microsoft Edge")
		rc.UserAgent, rc.Sensor.L5.UA = ua, ua
		rc.Sensor.L5.UAData.Brands = br
		rc.Headers = append(rc.Headers[:0:0], rc.Headers[:2]...)
		rc.Headers = append(rc.Headers, CHHeaders(br, false, "Windows")...)
		rc.Headers[1].Value = ua
	}))

	add("firefox-windows", mut(New(FirefoxWinUA, []string{"en-US", "en"}, nil), func(rc *signal.RequestContext) {
		desktopHW(rc.Sensor.L4, "Win32", 8, 0, "ANGLE (Intel, Intel(R) UHD Graphics Direct3D11 vs_5_0 ps_5_0), or similar")
		rc.Sensor.L4.HW.Battery = P(false)
		rc.Sensor.L4.Fonts = &signal.SensorFonts{Found: WinFonts}
		rc.Sensor.L4.WebRTC = &signal.SensorWebRTC{Done: P(true), PublicIPs: []string{"203.0.113.7"}}
	}))

	add("safari-macos", mut(New(SafariMacUA, []string{"en-GB", "en"}, nil), func(rc *signal.RequestContext) {
		rc.Enrich = signal.Enrichment{Country: "GB", Timezone: "Europe/London"}
		rc.Sensor.L5.TZ, rc.Sensor.L5.TZOffset = "Europe/London", P(0)
		desktopHW(rc.Sensor.L4, "MacIntel", 8, 0, "Apple GPU")
		rc.Sensor.L4.WebGL.Vendor = "Apple Inc."
		rc.Sensor.L4.Screen.DPR = P(2.0)
		rc.Sensor.L4.Fonts = &signal.SensorFonts{Found: MacFonts}
	}))

	add("safari-macos-fingerprint-protection", mut(New(SafariMacUA, []string{"en-US", "en"}, nil), func(rc *signal.RequestContext) {
		desktopHW(rc.Sensor.L4, "MacIntel", 8, 0, "Apple GPU")
		rc.Sensor.L4.Screen.DPR = P(2.0)
		rc.Sensor.L4.Fonts = &signal.SensorFonts{Found: []string{"Helvetica", "Arial"}} // only the system set
		rc.Sensor.L4.Canvas.Noise = P(true)
	}))

	add("ios-safari", mut(New(IPhoneUA, []string{"fr-FR", "fr"}, nil), func(rc *signal.RequestContext) {
		rc.Enrich = signal.Enrichment{Country: "FR", Timezone: "Europe/Paris"}
		mobileHW(rc.Sensor.L4, "iPhone", 6, 5, 3, 390, 844, "Apple GPU")
		rc.Sensor.L4.Fonts = &signal.SensorFonts{Found: []string{"Helvetica Neue", "Menlo", "Avenir"}}
		rc.Sensor.L4.WebRTC = &signal.SensorWebRTC{Done: P(true), PublicIPs: []string{"203.0.113.7"}, HasLocal: P(false)}
	}))

	add("ipados-desktop-mode", mut(New(SafariMacUA, []string{"en-US", "en"}, nil), func(rc *signal.RequestContext) {
		mobileHW(rc.Sensor.L4, "MacIntel", 8, 5, 2, 1024, 1366, "Apple GPU")
		rc.Sensor.L4.Fonts = &signal.SensorFonts{Found: []string{"Helvetica Neue", "Avenir", "Optima"}}
		rc.Sensor.L4.MQ = &signal.SensorMQ{Pointer: "coarse", Hover: P(false)}
	}))

	androidUA := "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"
	androidCH := func() ([]signal.SensorBrand, []signal.Header) {
		br := Brand("131", "Chromium", "Google Chrome")
		return br, CHHeaders(br, true, "Android")
	}
	br, ch := androidCH()
	add("android-chrome", mut(New(androidUA, []string{"de-CH", "de"}, ch), func(rc *signal.RequestContext) {
		mobileHW(rc.Sensor.L4, "Linux armv81", 8, 5, 2.625, 412, 915, "ANGLE (Google, Vulkan 1.3.0 (Mali-G715), Mali-G715)")
		rc.Sensor.L4.WebGL.Vendor = "Google Inc. (ARM)"
		rc.Sensor.L4.HW.Mem, rc.Sensor.L4.HW.Battery = P(8.0), P(true)
		rc.Sensor.L4.Fonts = &signal.SensorFonts{Found: AndroidFonts}
		rc.Sensor.L5.UAData = &signal.SensorUAData{Brands: br, Mobile: P(true), Platform: "Android"}
	}))

	add("android-desktop-site", mut(New("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", []string{"de-CH", "de"}, ch), func(rc *signal.RequestContext) {
		mobileHW(rc.Sensor.L4, "Linux armv81", 8, 5, 2.625, 980, 1800, "ANGLE (Google, Vulkan 1.3.0 (Mali-G715), Mali-G715)")
		rc.Sensor.L4.HW.Mem = P(8.0)
		rc.Sensor.L5.UAData = &signal.SensorUAData{Brands: br, Mobile: P(true), Platform: "Android"}
	}))

	samsungUA := "Mozilla/5.0 (Linux; Android 14; SAMSUNG SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/24.0 Chrome/117.0.0.0 Mobile Safari/537.36"
	sbr := Brand("117", "Chromium", "Samsung Internet")
	add("samsung-internet", mut(New(samsungUA, []string{"en-US", "en"}, CHHeaders(sbr, true, "Android")), func(rc *signal.RequestContext) {
		mobileHW(rc.Sensor.L4, "Linux armv81", 8, 5, 3, 384, 824, "ANGLE (Qualcomm, Adreno (TM) 740, OpenGL ES 3.2)")
		rc.Sensor.L4.HW.Mem = P(8.0)
		rc.Sensor.L4.Fonts = &signal.SensorFonts{Found: []string{"Roboto", "Samsung Sans", "Noto Sans"}}
		rc.Sensor.L5.UAData = &signal.SensorUAData{Brands: sbr, Mobile: P(true), Platform: "Android"}
	}))

	add("facebook-webview-ios", mut(New("Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 [FBAN/FBIOS;FBAV/460.0.0.0.0;FBDV/iPhone15,2]", []string{"en-US", "en"}, nil), func(rc *signal.RequestContext) {
		mobileHW(rc.Sensor.L4, "iPhone", 6, 5, 3, 390, 844, "Apple GPU")
	}))

	wvUA := "Mozilla/5.0 (Linux; Android 13; SM-A546B Build/TP1A.220624.014; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/131.0.6778.39 Mobile Safari/537.36 Instagram 330.0.0.0.0 Android"
	wbr := Brand("131", "Android WebView", "Chromium")
	add("instagram-android-webview", mut(New(wvUA, []string{"es-ES", "es"}, CHHeaders(wbr, true, "Android")), func(rc *signal.RequestContext) {
		rc.Enrich = signal.Enrichment{Country: "ES", Timezone: "Europe/Madrid"}
		rc.Sensor.L5.TZ = "Europe/Madrid"
		mobileHW(rc.Sensor.L4, "Linux armv81", 8, 5, 2.8, 360, 780, "ANGLE (ARM, Mali-G68, OpenGL ES 3.2)")
		rc.Sensor.L4.HW.Mem = P(4.0)
		rc.Sensor.L5.UAData = &signal.SensorUAData{Brands: wbr, Mobile: P(true), Platform: "Android"}
	}))

	add("brave-farbling", mut(chromeWin(), func(rc *signal.RequestContext) {
		rc.Sensor.L4.Canvas.Noise = P(true)
		rc.Sensor.L4.HW.Cores, rc.Sensor.L4.HW.Mem = P(4), P(8.0)
		rc.Sensor.L4.Fonts.Found = WinFonts[:6]
	}))

	add("firefox-rfp", mut(New(FirefoxWinUA, []string{"en-US", "en"}, nil), func(rc *signal.RequestContext) {
		rc.Sensor.L5.TZ, rc.Sensor.L5.TZOffset = "UTC", P(0) // RFP forces UTC
		desktopHW(rc.Sensor.L4, "Win32", 2, 0, "ANGLE (Intel, Intel(R) UHD Graphics Direct3D11 vs_5_0 ps_5_0), or similar")
		rc.Sensor.L4.Screen = &signal.SensorScreen{W: P(1400), H: P(900), AW: P(1400), AH: P(900), DPR: P(1.0), IW: P(1400), IH: P(900)}
		rc.Sensor.L4.Canvas.Noise = P(true)
		rc.Sensor.L4.Fonts = &signal.SensorFonts{Found: []string{"Arial", "Times New Roman", "Courier New"}}
	}))

	add("traveller-tz-ne-geo", mut(chromeWin(), func(rc *signal.RequestContext) {
		rc.Sensor.L5.TZ, rc.Sensor.L5.TZOffset = "America/New_York", P(300)
		rc.Sensor.L5.Lang, rc.Sensor.L5.Langs = "en-US", []string{"en-US", "en"}
		rc.Headers[0].Value = "en-US,en;q=0.9"
	}))

	add("multilingual", mut(chromeWin(), func(rc *signal.RequestContext) {
		rc.Sensor.L5.Lang, rc.Sensor.L5.Langs = "en-US", []string{"en-US", "de-CH", "fr", "es"}
		rc.Headers[0].Value = AcceptLanguage(rc.Sensor.L5.Langs)
	}))

	add("expat-foreign-language", mut(chromeWin(), func(rc *signal.RequestContext) {
		rc.Sensor.L5.Lang, rc.Sensor.L5.Langs = "ja-JP", []string{"ja-JP", "ja"}
		rc.Headers[0].Value = "ja-JP,ja;q=0.9"
	}))

	add("corporate-vpn-split-tunnel", mut(chromeWin(), func(rc *signal.RequestContext) {
		rc.Sensor.L4.WebRTC.PublicIPs = []string{"198.51.100.23"} // home address, HTTP exits via the VPN
		rc.Enrich = signal.Enrichment{Country: "US", Timezone: "America/Chicago"}
		rc.Attrs[signal.AttrIPChanged] = "1"
		rc.Attrs["ja4"] = "t13d1516h2_8daaf6152771_02713d6af862"
		rc.Attrs[signal.AttrJA4Sensor] = "t13d1516h2_8daaf6152771_02713d6af862"
	}))

	add("corporate-vpn-full-tunnel-private-candidates", mut(chromeWin(), func(rc *signal.RequestContext) {
		rc.Sensor.L4.WebRTC.PublicIPs = []string{"10.8.0.4", "100.64.1.9", "fd00::1"}
	}))

	add("rdp-session", mut(chromeWin(), func(rc *signal.RequestContext) {
		rc.Sensor.L4.WebGL.Renderer = "ANGLE (Microsoft, Microsoft Basic Render Driver Direct3D11 vs_5_0 ps_5_0, D3D11)"
		rc.Sensor.L4.HW.Cores = P(2)
	}))

	add("vmware-vdi", mut(chromeWin(), func(rc *signal.RequestContext) {
		rc.Sensor.L4.WebGL.Renderer = "ANGLE (VMware, VMware SVGA 3D Direct3D11 vs_5_0 ps_5_0, D3D11)"
		rc.Sensor.L4.HW.Cores = P(1)
	}))

	add("blocklisted-gpu-swiftshader", mut(chromeWin(), func(rc *signal.RequestContext) {
		rc.Sensor.L4.WebGL.Renderer = "ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero) (0x0000C0DE)), SwiftShader driver)"
	}))

	add("linux-desktop-no-gpu", mut(New("Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0", []string{"en-US", "en"}, nil), func(rc *signal.RequestContext) {
		desktopHW(rc.Sensor.L4, "Linux x86_64", 4, 0, "llvmpipe (LLVM 15.0.7, 256 bits)")
		rc.Sensor.L4.Fonts = &signal.SensorFonts{Found: LinuxFonts}
	}))

	add("firefox-zoomed-out", mut(New(FirefoxWinUA, []string{"en-US", "en"}, nil), func(rc *signal.RequestContext) {
		desktopHW(rc.Sensor.L4, "Win32", 8, 0, "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0), or similar")
		rc.Sensor.L4.Screen.IW, rc.Sensor.L4.Screen.IH = P(3840), P(1900) // 50 % page zoom
	}))

	add("mobile-network-handover", mut(chromeWin(), func(rc *signal.RequestContext) {
		rc.Attrs[signal.AttrIPChanged] = "1"
		rc.Attrs[signal.AttrTCPRTTMs] = "48"
		rc.Sensor.L5.RTT = []float64{145, 70, 62}
	}))
	return out
}

// Spoofs are visitors that fake a device; Want lists the signal IDs that must fire.
func Spoofs() []Case {
	var out []Case
	add := func(name string, rc *signal.RequestContext, want ...string) {
		out = append(out, Case{Name: name, RC: rc, Want: want})
	}

	// iPhone UA applied on desktop Chromium (UA override incl. HTTP header, Client Hints untouched).
	br := Brand("131", "Chromium", "Google Chrome")
	add("iphone-ua-on-desktop-chromium", mut(New(IPhoneUA, []string{"en-US", "en"}, CHHeaders(br, false, "Windows")), func(rc *signal.RequestContext) {
		desktopHW(rc.Sensor.L4, "Win32", 16, 16, "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 (0x00002504) Direct3D11 vs_5_0 ps_5_0, D3D11)")
		rc.Sensor.L4.HW.Battery = P(true)
		rc.Sensor.L4.Fonts = &signal.SensorFonts{Found: WinFonts}
		rc.Sensor.L5.UAData = &signal.SensorUAData{Brands: br, Mobile: P(false), Platform: "Windows"}
	}), "l4.hw.implausible", "l4.fonts.platform_mismatch", "l5.platform.impossible", "l5.ua.js_mismatch")

	// Mac Chrome UA header/JS override while Client Hints still say Windows.
	macChrome := "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	add("ua-override-without-ch-change", mut(New(macChrome, []string{"en-US", "en"}, CHHeaders(br, false, "Windows")), func(rc *signal.RequestContext) {
		desktopHW(rc.Sensor.L4, "Win32", 8, 8, "ANGLE (NVIDIA, NVIDIA GeForce GTX 1060 Direct3D11 vs_5_0 ps_5_0, D3D11)")
		rc.Sensor.L5.UAData = &signal.SensorUAData{Brands: br, Mobile: P(false), Platform: "Windows"}
	}), "l5.ua.js_mismatch", "l5.platform.impossible")

	add("tz-and-lang-spoof", mut(chromeWin(), func(rc *signal.RequestContext) {
		rc.Sensor.L5.TZ, rc.Sensor.L5.TZOffset = "Asia/Vladivostok", P(-600)
		rc.Sensor.L5.Lang, rc.Sensor.L5.Langs = "ru-RU", []string{"ru-RU", "ru"} // header still says de-CH
	}), "l5.tz.geo_mismatch", "l5.lang.header_mismatch")

	add("http-ua-differs-from-js-ua", mut(chromeWin(), func(rc *signal.RequestContext) {
		rc.Sensor.L5.UA = FirefoxWinUA
		rc.Sensor.L5.UAData = nil
	}), "l5.ua.js_mismatch")

	add("swiftshader-headless", mut(chromeWin(), func(rc *signal.RequestContext) {
		rc.Sensor.L4.WebGL.Renderer = "ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero) (0x0000C0DE)), SwiftShader driver)"
		rc.Sensor.L4.WebGL.Vendor = "Google Inc. (Google)"
		rc.Sensor.L4.Canvas.Noise = P(true)
	}), "l4.gpu.software_renderer", "l4.canvas.noise")

	add("safari-on-windows-ua", mut(New("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15", []string{"en-US"}, nil), func(rc *signal.RequestContext) {
		desktopHW(rc.Sensor.L4, "Win32", 8, 0, "ANGLE (NVIDIA, NVIDIA GeForce GTX 1060 Direct3D11 vs_5_0 ps_5_0, D3D11)")
	}), "l5.platform.impossible")

	add("mac-ua-with-windows-gpu-and-fonts", mut(New(SafariMacUA, []string{"en-US"}, nil), func(rc *signal.RequestContext) {
		desktopHW(rc.Sensor.L4, "MacIntel", 8, 0, "ANGLE (NVIDIA, NVIDIA GeForce GTX 1060 Direct3D11 vs_5_0 ps_5_0, D3D11)")
		rc.Sensor.L4.Fonts = &signal.SensorFonts{Found: WinFonts}
	}), "l5.platform.impossible", "l4.fonts.platform_mismatch")

	add("mobile-ua-desktop-screen-no-touch", mut(New("Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36", []string{"en-US"}, nil), func(rc *signal.RequestContext) {
		desktopHW(rc.Sensor.L4, "Linux x86_64", 8, 8, "ANGLE (Intel, Mesa Intel(R) UHD Graphics 630, OpenGL 4.6)")
	}), "l5.platform.impossible", "l4.hw.implausible")

	add("webrtc-leak-behind-proxy", mut(chromeWin(), func(rc *signal.RequestContext) {
		rc.Sensor.L4.WebRTC.PublicIPs = []string{"198.51.100.99"}
		rc.Attrs["ja4"] = "t13d1812h1_85036bcba153_b26ce05bbdd6"                // python-requests fetched the page
		rc.Attrs[signal.AttrJA4Sensor] = "t13d1517h2_8daaf6152771_cb7bf5808d99" // a real Chromium posted the payload
		rc.Attrs[signal.AttrIPChanged] = "1"
		rc.Attrs[signal.AttrTCPRTTMs] = "3"
		rc.Sensor.L5.RTT = []float64{280, 260, 270}
	}), "l4.webrtc.ip_mismatch", "l5.tls.sensor_mismatch", "l5.rtt.proxy_chain", "l5.ip.changed")
	return out
}
