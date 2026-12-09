package l5consistency

import (
	"context"
	"slices"
	"testing"
	"time"

	"antibot/decision/signal"
	"antibot/decision/signals/l4device"
	"antibot/decision/signals/l4device/devtest"
)

func collect(t testing.TB, rc *signal.RequestContext) []signal.Signal {
	t.Helper()
	sigs, err := New(nil).Collect(context.Background(), rc)
	if err != nil {
		t.Fatal(err)
	}
	return sigs
}

func find(sigs []signal.Signal, id string) *signal.Signal {
	for i := range sigs {
		if sigs[i].ID == id {
			return &sigs[i]
		}
	}
	return nil
}

func human() *signal.RequestContext { return devtest.Humans()[0].RC }

func TestContract(t *testing.T) {
	c := New(nil)
	if pc, ok := c.(signal.PhasedCollector); !ok || len(pc.Phases()) != 1 || pc.Phases()[0] != signal.PhaseSensor {
		t.Fatal("sensor phase only")
	}
	if signal.RunsIn(c, signal.PhaseRequest) || c.Layer() != signal.LayerConsistency || c.Name() != "l5consistency" {
		t.Fatal("identity")
	}
	reg := signal.NewRegistry()
	if err := reg.Register(c.Defs()...); err != nil {
		t.Fatal(err)
	}
	if len(c.Defs()) != 8 {
		t.Fatalf("defs = %d", len(c.Defs()))
	}
	for _, d := range Defs() {
		if d.Layer != signal.LayerConsistency || d.DefaultWeight <= 0 || d.Description == "" {
			t.Errorf("bad def %+v", d)
		}
	}
}

func TestNeutral(t *testing.T) {
	for name, rc := range map[string]*signal.RequestContext{
		"nil":        nil,
		"no sensor":  {Attrs: map[string]string{}},
		"empty":      {Sensor: &signal.SensorData{}},
		"empty l5":   {Sensor: &signal.SensorData{L5: &signal.SensorL5{}}},
		"invalid":    {Attrs: map[string]string{signal.AttrSensorStatus: signal.SensorStatusInvalid, signal.AttrIPChanged: "1"}},
		"nojs clean": {Attrs: map[string]string{signal.AttrSensorStatus: signal.SensorStatusNoJS, signal.AttrIPChanged: "0"}},
	} {
		if s := collect(t, rc); len(s) != 0 {
			t.Errorf("%s: %v", name, devtest.IDs(s))
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := New(nil).Collect(ctx, human()); err == nil {
		t.Error("cancelled ctx")
	}
}

func TestTZGeo(t *testing.T) {
	P := func(v int) *int { return &v }
	tests := []struct {
		name   string
		geo    string
		off    *int // JS getTimezoneOffset
		tz     string
		wantSc float64
	}{
		{"equal zurich", "Europe/Zurich", P(-60), "", 0},
		{"neighbour 1h (london vs zurich)", "Europe/Zurich", P(0), "", 0},
		{"neighbour 1h east", "Europe/Zurich", P(-120), "", 0},
		{"2h gap", "Europe/Zurich", P(-180), "", 0.35},
		{"4h gap", "Europe/Zurich", P(-300), "", 0.6},
		{"6h gap new york", "Europe/Zurich", P(300), "", 0.85},
		{"utc vs new york (RFP user)", "America/New_York", P(0), "", 0.85},
		{"derive from tz name", "Europe/Zurich", nil, "Asia/Tokyo", 0.85},
		{"tz name ok", "Europe/Zurich", nil, "Europe/Berlin", 0},
		{"unknown geo tz", "Mars/Olympus", P(300), "", 0},
		{"empty geo tz", "", P(300), "", 0},
		{"no sensor tz at all", "Europe/Zurich", nil, "", 0},
		{"garbage offset falls back to name", "Europe/Zurich", P(9999), "Asia/Tokyo", 0.85},
		{"half hour zones (india vs dubai) 1.5h", "Asia/Dubai", P(-330), "", 0.35},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rc := &signal.RequestContext{ReceivedAt: devtest.Now, Enrich: signal.Enrichment{Timezone: tc.geo},
				Sensor: &signal.SensorData{L5: &signal.SensorL5{TZ: tc.tz, TZOffset: tc.off}}}
			s := find(collect(t, rc), IDTZGeo)
			if tc.wantSc == 0 {
				if s != nil {
					t.Fatalf("unexpected %+v", s)
				}
				return
			}
			if s == nil || s.Score != tc.wantSc {
				t.Fatalf("got %+v want score %v", s, tc.wantSc)
			}
		})
	}
	t.Run("dst aware", func(t *testing.T) {
		// 2026-07-15: Zurich is UTC+2; a browser at UTC+1 (e.g. fixed offset) is within 1 h.
		rc := &signal.RequestContext{ReceivedAt: time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC), Enrich: signal.Enrichment{Timezone: "Europe/Zurich"},
			Sensor: &signal.SensorData{L5: &signal.SensorL5{TZOffset: P(-120)}}}
		if find(collect(t, rc), IDTZGeo) != nil {
			t.Fatal("summer time must match")
		}
	})
	t.Run("private ip neutral", func(t *testing.T) {
		rc := &signal.RequestContext{ReceivedAt: devtest.Now, Enrich: signal.Enrichment{Timezone: "Europe/Zurich", IsPrivate: true},
			Sensor: &signal.SensorData{L5: &signal.SensorL5{TZOffset: P(300)}}}
		if find(collect(t, rc), IDTZGeo) != nil {
			t.Fatal("private ip")
		}
	})
	t.Run("zero ReceivedAt uses now", func(t *testing.T) {
		rc := &signal.RequestContext{Enrich: signal.Enrichment{Timezone: "Europe/Zurich"}, Sensor: &signal.SensorData{L5: &signal.SensorL5{TZOffset: P(300)}}}
		if find(collect(t, rc), IDTZGeo) == nil {
			t.Fatal("expected mismatch")
		}
	})
}

func TestLangHeader(t *testing.T) {
	tests := []struct {
		name   string
		header string
		langs  []string
		lang   string
		want   float64
	}{
		{"same", "en-US,en;q=0.9", []string{"en-US", "en"}, "", 0},
		{"case and underscore", "EN_us,en;q=0.9", []string{"en-US"}, "", 0},
		{"region differs", "en-GB,en;q=0.9", []string{"en-US", "en"}, "", 0.3},
		{"region only on one side", "en,en-US;q=0.9", []string{"en-US"}, "", 0},
		{"different language", "de-CH,de;q=0.9", []string{"ru-RU", "ru"}, "", 0.9},
		{"js language later in header", "de-CH,en;q=0.9", []string{"en-US"}, "", 0.4},
		{"fallback to navigator.language", "fr-FR", nil, "de-DE", 0.9},
		{"chinese script subtag", "zh-CN,zh;q=0.9", []string{"zh-Hans-CN"}, "", 0},
		{"legacy iw/he", "he-IL,he;q=0.9", []string{"iw-IL"}, "", 0},
		{"no/nb", "nb-NO,nb;q=0.9", []string{"no"}, "", 0},
		{"wildcard header ignored", "*", []string{"en-US"}, "", 0},
		{"empty header neutral", "", []string{"en-US"}, "", 0},
		{"no js language neutral", "en-US", nil, "", 0},
		{"q-values and spaces", " fr-CH , fr;q=0.9, en;q=0.8", []string{"fr-CH", "fr", "en"}, "", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rc := &signal.RequestContext{Headers: []signal.Header{{Name: "Accept-Language", Value: tc.header}},
				Sensor: &signal.SensorData{L5: &signal.SensorL5{Langs: tc.langs, Lang: tc.lang}}}
			s := find(collect(t, rc), IDLangHeader)
			if (s == nil) != (tc.want == 0) || s != nil && s.Score != tc.want {
				t.Fatalf("got %+v want %v", s, tc.want)
			}
		})
	}
	if l, r := primary("zh-Hant-TW"); l != "zh" || r != "TW" {
		t.Errorf("primary: %s %s", l, r)
	}
	if l, r := primary("en"); l != "en" || r != "" {
		t.Errorf("primary: %s %s", l, r)
	}
	if l, r := primary("in_ID"); l != "id" || r != "ID" {
		t.Errorf("primary: %s %s", l, r)
	}
}

func TestLangGeo(t *testing.T) {
	tests := []struct {
		name    string
		country string
		langs   []string
		want    float64
	}{
		{"swiss german", "CH", []string{"de-CH", "de"}, 0},
		{"german english only", "DE", []string{"en-US"}, 0.3},
		{"swiss with a local language later", "CH", []string{"en-US", "fr"}, 0},
		{"japanese in switzerland", "CH", []string{"ja-JP"}, 0.6},
		{"us spanish", "US", []string{"es-MX"}, 0},
		{"unknown country neutral", "ZZ", []string{"ja"}, 0},
		{"no country neutral", "", []string{"ja"}, 0},
		{"norwegian", "NO", []string{"no"}, 0},
		{"single lang field", "FR", nil, 0.6},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			l5 := &signal.SensorL5{Langs: tc.langs}
			if tc.langs == nil {
				l5.Lang = "ja-JP"
			}
			rc := &signal.RequestContext{Enrich: signal.Enrichment{Country: tc.country}, Sensor: &signal.SensorData{L5: l5}}
			s := find(collect(t, rc), IDLangGeo)
			if (s == nil) != (tc.want == 0) || s != nil && s.Score != tc.want {
				t.Fatalf("got %+v want %v", s, tc.want)
			}
		})
	}
	rc := &signal.RequestContext{Enrich: signal.Enrichment{Country: "FR"}, Sensor: &signal.SensorData{L5: &signal.SensorL5{}}}
	if find(collect(t, rc), IDLangGeo) != nil {
		t.Error("no language neutral")
	}
	rc = &signal.RequestContext{Enrich: signal.Enrichment{Country: "FR", IsPrivate: true}, Sensor: &signal.SensorData{L5: &signal.SensorL5{Langs: []string{"ja"}}}}
	if find(collect(t, rc), IDLangGeo) != nil {
		t.Error("private neutral")
	}
	for c, set := range countryLangs {
		if len(c) != 2 || set == "" {
			t.Errorf("bad row %s", c)
		}
	}
}

func TestUAJS(t *testing.T) {
	br := devtest.Brand("131", "Chromium", "Google Chrome")
	chWin := devtest.CHHeaders(br, false, "Windows")
	P := devtest.P[bool]
	mk := func(httpUA, jsUA string, ch []signal.Header, ud *signal.SensorUAData) *signal.RequestContext {
		rc := devtest.New(httpUA, []string{"en-US"}, ch)
		rc.Sensor.L5.UA = jsUA
		rc.Sensor.L5.UAData = ud
		return rc
	}
	win := &signal.SensorUAData{Brands: br, Mobile: P(false), Platform: "Windows"}
	tests := []struct {
		name string
		rc   *signal.RequestContext
		want float64
		rule string
	}{
		{"consistent", mk(devtest.ChromeWinUA, devtest.ChromeWinUA, chWin, win), 0, ""},
		{"http vs js family", mk(devtest.ChromeWinUA, devtest.FirefoxWinUA, nil, nil), 1, "http_vs_js_ua"},
		{"http vs js os", mk(devtest.ChromeWinUA, "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36", nil, nil), 1, "http_vs_js_ua"},
		{"http vs js minor", mk(devtest.ChromeWinUA, devtest.ChromeWinUA[:len(devtest.ChromeWinUA)-3]+"999", nil, nil), 0.5, "http_vs_js_ua_minor"},
		{"whitespace only", mk(devtest.ChromeWinUA, devtest.ChromeWinUA+" ", nil, nil), 0, ""},
		{"uadata platform vs ua", mk(devtest.ChromeWinUA, devtest.ChromeWinUA, nil, &signal.SensorUAData{Brands: br, Platform: "macOS"}), 0.9, "uadata_platform_vs_ua"},
		{"android vs linux ua tolerated", mk("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36", nil, &signal.SensorUAData{Brands: br, Platform: "Android", Mobile: P(true)}), 0, ""},
		{"uadata mobile false on phone ua", mk("Mozilla/5.0 (Linux; Android 14; Pixel 8) Chrome/131.0.0.0 Mobile Safari/537.36", "Mozilla/5.0 (Linux; Android 14; Pixel 8) Chrome/131.0.0.0 Mobile Safari/537.36", nil, &signal.SensorUAData{Brands: br, Platform: "Android", Mobile: P(false)}), 0.9, "uadata_mobile_vs_ua"},
		{"uadata mobile true on windows ua", mk(devtest.ChromeWinUA, devtest.ChromeWinUA, nil, &signal.SensorUAData{Brands: br, Platform: "Windows", Mobile: P(true)}), 0.9, "uadata_mobile_vs_ua"},
		{"ch platform vs uadata", mk(devtest.ChromeWinUA, devtest.ChromeWinUA, devtest.CHHeaders(br, false, "macOS"), win), 0.9, "uadata_platform_vs_ch"},
		{"ch mobile vs uadata", mk(devtest.ChromeWinUA, devtest.ChromeWinUA, devtest.CHHeaders(br, true, "Windows"), win), 0.9, "uadata_mobile_vs_ch"},
		{"brands vs ch", mk(devtest.ChromeWinUA, devtest.ChromeWinUA, devtest.CHHeaders(devtest.Brand("131", "Firefox"), false, "Windows"), win), 0.8, "uadata_brands_vs_ch"},
		{"grease only brands neutral", mk(devtest.ChromeWinUA, devtest.ChromeWinUA, chWin, &signal.SensorUAData{Brands: []signal.SensorBrand{{Brand: "Not/A)Brand", Version: "8"}}, Platform: "Windows"}), 0, ""},
		{"no ch headers: uadata alone ok", mk(devtest.ChromeWinUA, devtest.ChromeWinUA, nil, win), 0, ""},
		{"no js ua neutral", mk(devtest.ChromeWinUA, "", nil, nil), 0, ""},
		{"several rules add 0.1", mk(devtest.ChromeWinUA, devtest.FirefoxWinUA, devtest.CHHeaders(br, true, "macOS"), &signal.SensorUAData{Brands: br, Platform: "Windows", Mobile: P(false)}), 1, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := find(collect(t, tc.rc), IDUAJS)
			if (s == nil) != (tc.want == 0) {
				t.Fatalf("got %+v want %v", s, tc.want)
			}
			if s != nil && s.Score != tc.want {
				t.Fatalf("score %v want %v (%v)", s.Score, tc.want, s.Evidence)
			}
			if tc.rule != "" && s.Evidence["rules"] != tc.rule {
				t.Fatalf("rule %q want %q", s.Evidence["rules"], tc.rule)
			}
		})
	}
	// header UA missing from rc.UserAgent: taken from the header list
	rc := devtest.New(devtest.ChromeWinUA, nil, nil)
	rc.UserAgent = ""
	rc.Sensor.L5.UA = devtest.FirefoxWinUA
	if find(collect(t, rc), IDUAJS) == nil {
		t.Error("header UA fallback")
	}
	if !hasQuoted(`"Chromium";v="131", "Google Chrome";v="131"`, "Google Chrome") || hasQuoted(`"Chromium";v="131"`, "Chrome") || hasQuoted("", "x") {
		t.Error("hasQuoted")
	}
}

func TestPlatformImpossible(t *testing.T) {
	P := devtest.P[int]
	type mod func(rc *signal.RequestContext)
	gpu := func(r string) mod {
		return func(rc *signal.RequestContext) {
			rc.Sensor.L4 = &signal.SensorL4{WebGL: &signal.SensorWebGL{Renderer: r}}
		}
	}
	hw := func(platform string, touch, w, h int) mod {
		return func(rc *signal.RequestContext) {
			rc.Sensor.L4 = &signal.SensorL4{HW: &signal.SensorHW{Platform: platform, Touch: P(touch)}, Screen: &signal.SensorScreen{W: P(w), H: P(h)}}
		}
	}
	const (
		safariWin   = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15"
		safariLinux = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15"
		safariDroid = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile Safari/605.1.15"
		oldAndroid  = "Mozilla/5.0 (Linux; U; Android 4.1.2; en-us; GT-I9100) AppleWebKit/534.30 (KHTML, like Gecko) Version/4.0 Mobile Safari/534.30"
		androidUA   = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"
		linuxUA     = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	)
	tests := []struct {
		name string
		ua   string
		mod  mod
		rule string // "" = must not fire
	}{
		{"safari on windows", safariWin, nil, "safari_on_windows"},
		{"safari on linux", safariLinux, nil, "safari_on_linux"},
		{"safari on android", safariDroid, nil, "safari_on_android"},
		{"old android stock browser ok", oldAndroid, nil, ""},
		{"safari on mac ok", devtest.SafariMacUA, nil, ""},
		{"safari on ios ok", devtest.IPhoneUA, nil, ""},
		{"ios with angle d3d11", devtest.IPhoneUA, gpu("ANGLE (NVIDIA, NVIDIA GeForce GTX 1060 Direct3D11 vs_5_0 ps_5_0, D3D11)"), "ios_non_apple_gpu"},
		{"ios with intel", devtest.IPhoneUA, gpu("Intel Iris OpenGL Engine"), "ios_non_apple_gpu"},
		{"ios with apple gpu ok", devtest.IPhoneUA, gpu("Apple GPU"), ""},
		{"ios without webgl ok", devtest.IPhoneUA, nil, ""},
		{"macos with direct3d", devtest.SafariMacUA, gpu("ANGLE (NVIDIA, NVIDIA GeForce GTX 1060 Direct3D11 vs_5_0 ps_5_0, D3D11)"), "macos_direct3d"},
		{"macos with metal ok", devtest.SafariMacUA, gpu("ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)"), ""},
		{"macos with amd opengl ok", devtest.SafariMacUA, gpu("AMD Radeon Pro 5500M OpenGL Engine"), ""},
		{"macos old nvidia opengl ok", devtest.SafariMacUA, gpu("NVIDIA GeForce GT 650M OpenGL Engine"), ""},
		{"windows with apple gpu", devtest.ChromeWinUA, gpu("Apple GPU"), "windows_apple_gpu"},
		{"windows with nvidia ok", devtest.ChromeWinUA, gpu("ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)"), ""},
		{"android with apple gpu", androidUA, gpu("Apple GPU"), "android_d3d_or_apple_gpu"},
		{"android with d3d", androidUA, gpu("ANGLE (Intel, Direct3D11)"), "android_d3d_or_apple_gpu"},
		{"android with mali ok", androidUA, gpu("ANGLE (ARM, Mali-G715, OpenGL ES 3.2)"), ""},
		{"linux with d3d", linuxUA, gpu("ANGLE (NVIDIA, Direct3D11)"), "linux_d3d_or_apple_gpu"},
		{"linux with mesa ok", linuxUA, gpu("Mesa Intel(R) UHD Graphics 630"), ""},
		{"platform win32 with mac ua", devtest.SafariMacUA, hw("Win32", 0, 1920, 1080), "platform_vs_ua_os"},
		{"platform macintel with windows ua", devtest.ChromeWinUA, hw("MacIntel", 0, 1920, 1080), "platform_vs_ua_os"},
		{"platform iphone with android ua", androidUA, hw("iPhone", 5, 400, 800), "platform_vs_ua_os"},
		{"platform linux with windows ua", devtest.ChromeWinUA, hw("Linux x86_64", 0, 1920, 1080), "platform_vs_ua_os"},
		{"platform win32 ok", devtest.ChromeWinUA, hw("Win32", 0, 1920, 1080), ""},
		{"platform macintel on ipados desktop ok", devtest.SafariMacUA, hw("MacIntel", 5, 1024, 1366), ""},
		{"platform macintel with ios ua ok", devtest.IPhoneUA, hw("MacIntel", 5, 390, 844), ""},
		{"platform iphone ok", devtest.IPhoneUA, hw("iPhone", 5, 390, 844), ""},
		{"platform linux armv8l with android ok", androidUA, hw("Linux armv8l", 5, 412, 915), ""},
		{"platform linux with chromeos ok", "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 Chrome/131 Safari/537.36", hw("Linux x86_64", 0, 1920, 1080), ""},
		{"unknown platform string ok", devtest.ChromeWinUA, hw("FreeBSD amd64", 0, 1920, 1080), ""},
		{"phone ua desktop screen no touch", androidUA, hw("Linux armv8l", 0, 1920, 1080), "phone_ua_desktop_screen_no_touch"},
		{"phone ua small screen no touch ok", androidUA, hw("Linux armv8l", 0, 412, 915), ""},
		{"phone ua large landscape with touch ok", androidUA, hw("Linux armv8l", 5, 1080, 2400), ""},
		{"tablet ua desktop screen ok", "Mozilla/5.0 (Linux; Android 14; SM-X900) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36", hw("Linux armv8l", 0, 2560, 1600), ""},
		{"unknown ua neutral", "curl/8", hw("Win32", 0, 1, 1), ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rc := &signal.RequestContext{UserAgent: tc.ua, Sensor: &signal.SensorData{L4: &signal.SensorL4{}, L5: &signal.SensorL5{}}}
			if tc.mod != nil {
				tc.mod(rc)
			}
			s := find(collect(t, rc), IDPlatform)
			if tc.rule == "" {
				if s != nil {
					t.Fatalf("unexpected %+v", s)
				}
				return
			}
			if s == nil || s.Evidence["rules"] != tc.rule {
				t.Fatalf("want %s got %+v", tc.rule, s)
			}
		})
	}
	// userAgentData under a WebKit/Gecko UA
	for name, ua := range map[string]string{"iphone": devtest.IPhoneUA, "firefox": devtest.FirefoxWinUA, "safari": devtest.SafariMacUA} {
		rc := &signal.RequestContext{UserAgent: ua, Sensor: &signal.SensorData{L5: &signal.SensorL5{UAData: &signal.SensorUAData{Platform: "Windows"}}}}
		if s := find(collect(t, rc), IDPlatform); s == nil || s.Evidence["rules"] != "uadata_on_non_chromium_ua" {
			t.Errorf("%s: %+v", name, s)
		}
	}
	// several rules raise the score by 0.05 each (cap 1)
	rc := &signal.RequestContext{UserAgent: safariWin, Sensor: &signal.SensorData{L4: &signal.SensorL4{
		HW: &signal.SensorHW{Platform: "MacIntel"}, WebGL: &signal.SensorWebGL{Renderer: "Apple GPU"}}}}
	s := find(collect(t, rc), IDPlatform)
	if s == nil || s.Score != 1 || s.Evidence["rules"] != "safari_on_windows,windows_apple_gpu,platform_vs_ua_os" {
		t.Errorf("multi-rule score: %+v", s)
	}
	// JS UA is used when no HTTP UA exists
	rc = &signal.RequestContext{Sensor: &signal.SensorData{L5: &signal.SensorL5{UA: safariWin}}}
	if find(collect(t, rc), IDPlatform) == nil {
		t.Error("JS UA fallback")
	}
}

func TestRTT(t *testing.T) {
	tests := []struct {
		name string
		tcp  string
		rtt  []float64
		want bool
	}{
		{"consistent", "20", []float64{35, 22, 24}, false},
		{"slightly higher (server time)", "20", []float64{60, 45, 48}, false},
		{"proxy chain", "3", []float64{280, 260, 270}, true},
		{"exact thresholds not crossed (excess 60)", "5", []float64{65, 65, 65}, false},
		{"ratio below 4", "100", []float64{300, 310, 320}, false},
		{"just above both", "10", []float64{80, 81, 82}, true},
		{"first sample is connection setup: median ignores it", "20", []float64{400, 24, 22}, false},
		{"two samples use the minimum", "20", []float64{400, 410}, true},
		{"two samples, one fast", "20", []float64{400, 30}, false},
		{"loopback tcp rtt 0", "0", []float64{400, 400, 400}, true},
		{"no tcp rtt (neutral)", "", []float64{400, 400, 400}, false},
		{"garbage tcp rtt", "abc", []float64{400, 400, 400}, false},
		{"negative tcp rtt", "-1", []float64{400, 400, 400}, false},
		{"single sample", "5", []float64{400}, false},
		{"zero samples ignored", "5", []float64{0, 0, 400}, false},
		{"absurd samples ignored", "5", []float64{20000, 30000}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rc := &signal.RequestContext{Attrs: map[string]string{signal.AttrTCPRTTMs: tc.tcp}, Sensor: &signal.SensorData{L5: &signal.SensorL5{RTT: tc.rtt}}}
			s := find(collect(t, rc), IDRTTProxy)
			if (s != nil) != tc.want {
				t.Fatalf("got %+v want %v", s, tc.want)
			}
			if s != nil && (s.Score <= 0 || s.Score > 1) {
				t.Fatalf("score %v", s.Score)
			}
		})
	}
	// score grows with the gap
	mk := func(rtt float64) float64 {
		rc := &signal.RequestContext{Attrs: map[string]string{signal.AttrTCPRTTMs: "5"}, Sensor: &signal.SensorData{L5: &signal.SensorL5{RTT: []float64{rtt, rtt, rtt}}}}
		if s := find(collect(t, rc), IDRTTProxy); s != nil {
			return s.Score
		}
		return 0
	}
	if !(mk(100) < mk(200) && mk(200) <= mk(400)) {
		t.Errorf("score not monotonic: %v %v %v", mk(100), mk(200), mk(400))
	}
}

func TestIPChanged(t *testing.T) {
	rc := &signal.RequestContext{Attrs: map[string]string{signal.AttrIPChanged: "1"}}
	if s := find(collect(t, rc), IDIPChanged); s == nil || s.Score != 1 {
		t.Fatalf("%+v", s)
	}
	rc.Attrs[signal.AttrIPChanged] = "0"
	if find(collect(t, rc), IDIPChanged) != nil {
		t.Fatal("ip_changed=0 must be neutral")
	}
}

func TestTLSSensorMismatch(t *testing.T) {
	const (
		chrome = "t13d1517h2_8daaf6152771_cb7bf5808d99"
		ffox   = "t13d1517h2_8daaf6152771_3cbfd9057e0d"
		safari = "t13d2613h2_2802a3db6c62_845d286b0d67"
		python = "t13d1812h1_85036bcba153_b26ce05bbdd6"
		goLib  = "t13d1312h2_f57a46bbacb6_ab7e3b40a677"
	)
	tests := []struct {
		name, page, sensor string
		want               float64
	}{
		{"identical", chrome, chrome, 0},
		{"chromium vs firefox", chrome, ffox, 1},
		{"chromium vs safari", chrome, safari, 1},
		{"python page, chromium sensor", python, chrome, 1},
		{"chromium page, python sensor", chrome, python, 1},
		{"two libraries are one class", python, goLib, 0},
		{"missing page ja4", "", chrome, 0},
		{"missing sensor ja4", chrome, "", 0},
		{"one side unknown", chrome, "t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb", 0},
		{"unknown, same shape (ext hash or ext count differs)", "t13d1516h2_aaaaaaaaaaaa_111111111111", "t13d1518h2_aaaaaaaaaaaa_222222222222", 0},
		{"unknown, quic vs tcp same shape", "t13d1516h2_aaaaaaaaaaaa_111111111111", "q13d1516h2_aaaaaaaaaaaa_222222222222", 0},
		{"unknown, different cipher count", "t13d1516h2_aaaaaaaaaaaa_111111111111", "t13d2216h2_bbbbbbbbbbbb_222222222222", 0.3},
		{"unknown, different alpn", "t13d1516h2_aaaaaaaaaaaa_111111111111", "t13d1516h1_aaaaaaaaaaaa_111111111111", 0.3},
		{"malformed", "short", "alsoshort", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rc := &signal.RequestContext{Attrs: map[string]string{"ja4": tc.page, signal.AttrJA4Sensor: tc.sensor}}
			s := find(collect(t, rc), IDTLSSensor)
			if (s == nil) != (tc.want == 0) || s != nil && s.Score != tc.want {
				t.Fatalf("got %+v want %v", s, tc.want)
			}
		})
	}
	// the sensor side can also be classified from its raw ClientHello
	hello := devtestClientHello(t)
	rc := &signal.RequestContext{Attrs: map[string]string{"ja4": python, signal.AttrJA4Sensor: "t13d9999h2_unknownunkn_unknownunkn"}, TLS: &signal.TLSInfo{RawClientHello: hello}}
	if s := find(collect(t, rc), IDTLSSensor); s == nil || s.Score != 1 || s.Confidence >= 0.95 {
		t.Fatalf("hello classification: %+v", s)
	}
	rc.TLS.RawClientHello = []byte{1, 2, 3}
	if find(collect(t, rc), IDTLSSensor) != nil {
		t.Fatal("garbage hello must be neutral")
	}
}

func TestGuardrailHumans(t *testing.T) {
	l4c := l4device.New()
	l5c := New(nil)
	all := append(l4device.Defs(), Defs()...)
	for _, hc := range devtest.Humans() {
		t.Run(hc.Name, func(t *testing.T) {
			s4, _ := l4c.Collect(context.Background(), hc.RC)
			s5, err := l5c.Collect(context.Background(), hc.RC)
			if err != nil {
				t.Fatal(err)
			}
			sigs := append(append([]signal.Signal(nil), s4...), s5...)
			if r := devtest.Risk(devtest.Points(sigs, all)); r >= devtest.BalancedChallenge {
				t.Fatalf("combined L4+L5 reaches Challenge: %.1f %v", r, devtest.IDs(sigs))
			}
			for _, s := range s5 {
				if r := devtest.Risk(devtest.Points([]signal.Signal{s}, all)); r >= devtest.BalancedBot {
					t.Fatalf("%s alone reaches Bot (%.1f)", s.ID, r)
				}
				if s.Layer != signal.LayerConsistency || s.Score <= 0 || s.Score > 1 || s.Confidence <= 0 || s.Confidence > 1 {
					t.Fatalf("bad signal %+v", s)
				}
			}
		})
	}
}

func TestSpoofsCaught(t *testing.T) {
	l4c := l4device.New()
	l5c := New(nil)
	all := append(l4device.Defs(), Defs()...)
	for _, sc := range devtest.Spoofs() {
		t.Run(sc.Name, func(t *testing.T) {
			s4, _ := l4c.Collect(context.Background(), sc.RC)
			s5, _ := l5c.Collect(context.Background(), sc.RC)
			sigs := append(append([]signal.Signal(nil), s4...), s5...)
			got := devtest.IDs(sigs)
			for _, id := range sc.Want {
				if !slices.Contains(got, id) {
					t.Errorf("missing %s (got %v)", id, got)
				}
			}
		})
	}
	// the strongest spoofs must clear the Challenge band on L4+L5 evidence alone
	for _, name := range []string{"iphone-ua-on-desktop-chromium", "mac-ua-with-windows-gpu-and-fonts", "webrtc-leak-behind-proxy"} {
		for _, sc := range devtest.Spoofs() {
			if sc.Name != name {
				continue
			}
			s4, _ := l4c.Collect(context.Background(), sc.RC)
			s5, _ := l5c.Collect(context.Background(), sc.RC)
			if r := devtest.Risk(devtest.Points(append(s4, s5...), all)); r < devtest.BalancedChallenge {
				t.Errorf("%s: risk %.1f below Challenge", name, r)
			}
		}
	}
}

// Real payloads captured by the T-021 sensor: automation artefacts of Playwright 1.65.
func TestRealFixtures(t *testing.T) {
	want := map[string][]string{
		// Playwright WebKit on Windows: platform Win32 under a Mac UA.
		"webkit-headed":        {IDPlatform},
		"webkit-headed.full":   {IDPlatform},
		"webkit-headless":      {IDPlatform},
		"webkit-headless.full": {IDPlatform},
	}
	for _, fc := range devtest.Fixtures() {
		t.Run(fc.Name, func(t *testing.T) {
			got := devtest.IDs(collect(t, fc.RC))
			if w := want[fc.Name]; !slices.Equal(got, w) && (len(got) != 0 || len(w) != 0) {
				t.Fatalf("signals = %v, want %v", got, w)
			}
		})
	}
}

// Humans should fire nothing except the documented, individually weak signals.
func TestHumanExpectedSignals(t *testing.T) {
	want := map[string][]string{
		"safari-macos-fingerprint-protection": {"l4.canvas.noise"},
		"brave-farbling":                      {"l4.canvas.noise"},
		"firefox-rfp":                         {"l4.canvas.noise"},
		"traveller-tz-ne-geo":                 {IDTZGeo},
		"expat-foreign-language":              {IDLangGeo},
		"corporate-vpn-split-tunnel":          {"l4.webrtc.ip_mismatch", IDIPChanged, IDTZGeo},
		"rdp-session":                         {"l4.gpu.software_renderer"},
		"vmware-vdi":                          {"l4.gpu.software_renderer", "l4.hw.implausible"},
		"blocklisted-gpu-swiftshader":         {"l4.gpu.software_renderer"},
		"linux-desktop-no-gpu":                {"l4.gpu.software_renderer"},
		"firefox-zoomed-out":                  {"l4.hw.implausible"},
		"mobile-network-handover":             {IDIPChanged},
	}
	for _, hc := range devtest.Humans() {
		s4, _ := l4device.New().Collect(context.Background(), hc.RC)
		s5, _ := New(nil).Collect(context.Background(), hc.RC)
		got := devtest.IDs(append(append([]signal.Signal(nil), s4...), s5...))
		w := append([]string(nil), want[hc.Name]...)
		slices.Sort(w)
		if !slices.Equal(got, w) && (len(got) != 0 || len(w) != 0) {
			t.Errorf("%s: signals %v, want %v", hc.Name, got, w)
		}
	}
}

// Fix 14: JA4 values captured from real browsers in T-027a (decision/fingerprint/tlsfp/profiles.json "sources").
func TestTLSSensorMismatchCapturedJA4(t *testing.T) {
	const (
		edgeSNI     = "t13d1516h2_8daaf6152771_806a8c22fdea" // Edge 157, normal launch, https://localhost
		edgeNoSNI   = "t13i1515h2_8daaf6152771_806a8c22fdea" // Edge 157, IP-literal host
		edgeB       = "t13i1516h2_8daaf6152771_a87ad97598a9" // second Edge 157 hello seen in the matrix
		chromeNo    = "t13i1516h2_8daaf6152771_cb7bf5808d99" // Chrome 157, IP-literal host
		ffoxNoSNI   = "t13i1516h2_8daaf6152771_3cbfd9057e0d" // Firefox 159 (Playwright stand-in)
		ffoxSNI     = "t13d1517h2_8daaf6152771_3cbfd9057e0d"
		webkitSNI   = "t13d1807h2_796efca44d18_2279857f26d6" // Playwright WebKit 27 on Windows (stand-in for Safari)
		pythonHello = "t13d1812h1_85036bcba153_b26ce05bbdd6"
	)
	tests := []struct {
		name, page, sensor string
		want               float64
	}{
		{"edge page, edge sensor (no SNI vs SNI)", edgeSNI, edgeNoSNI, 0},
		{"edge variants are one family", edgeNoSNI, edgeB, 0},
		{"edge page, chrome sensor: both Chromium", edgeSNI, chromeNo, 0},
		{"edge page, firefox sensor", edgeSNI, ffoxSNI, 1},
		{"edge page (no SNI), firefox sensor (no SNI)", edgeNoSNI, ffoxNoSNI, 1},
		{"firefox page, edge sensor", ffoxSNI, edgeSNI, 1},
		{"firefox SNI vs no SNI", ffoxSNI, ffoxNoSNI, 0},
		{"edge page, python-library sensor", edgeSNI, pythonHello, 1},
		{"webkit stand-in page, chrome sensor", webkitSNI, chromeNo, 1},
		{"chrome page, webkit stand-in sensor", chromeNo, webkitSNI, 1},
		{"webkit page, webkit sensor", webkitSNI, "t13i1806h2_796efca44d18_2279857f26d6", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rc := &signal.RequestContext{Attrs: map[string]string{"ja4": tc.page, signal.AttrJA4Sensor: tc.sensor}}
			s := find(collect(t, rc), IDTLSSensor)
			if (s == nil) != (tc.want == 0) || s != nil && (s.Score != tc.want || s.Confidence != 0.95) {
				t.Fatalf("got %+v want score %v", s, tc.want)
			}
		})
	}
}
