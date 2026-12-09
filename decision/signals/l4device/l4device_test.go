package l4device

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"antibot/decision/signal"
	"antibot/decision/signals/l4device/devtest"
)

func collect(t testing.TB, rc *signal.RequestContext) []signal.Signal {
	t.Helper()
	sigs, err := New().Collect(context.Background(), rc)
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

func TestContract(t *testing.T) {
	c := New()
	pc, ok := c.(signal.PhasedCollector)
	if !ok || len(pc.Phases()) != 1 || pc.Phases()[0] != signal.PhaseSensor {
		t.Fatal("collector must run in the sensor phase only")
	}
	if signal.RunsIn(c, signal.PhaseRequest) || !signal.RunsIn(c, signal.PhaseSensor) {
		t.Fatal("RunsIn")
	}
	if c.Layer() != signal.LayerDevice || c.Name() != "l4device" {
		t.Fatal("identity")
	}
	reg := signal.NewRegistry()
	if err := reg.Register(c.Defs()...); err != nil {
		t.Fatal(err)
	}
	if len(c.Defs()) != 5 {
		t.Fatalf("defs = %d", len(c.Defs()))
	}
	for _, d := range Defs() {
		if d.Layer != signal.LayerDevice || d.DefaultWeight <= 0 || d.Description == "" {
			t.Errorf("bad def %+v", d)
		}
	}
}

func TestNeutralWithoutData(t *testing.T) {
	for name, rc := range map[string]*signal.RequestContext{
		"nil rc":         nil,
		"nil sensor":     {},
		"nil l4":         {Sensor: &signal.SensorData{}},
		"empty l4":       {Sensor: &signal.SensorData{L4: &signal.SensorL4{}}},
		"empty subprobe": {Sensor: &signal.SensorData{L4: &signal.SensorL4{HW: &signal.SensorHW{}, Screen: &signal.SensorScreen{}, WebGL: &signal.SensorWebGL{}, Fonts: &signal.SensorFonts{}, WebRTC: &signal.SensorWebRTC{}, Canvas: &signal.SensorCanvas{}}}},
	} {
		if sigs, err := New().Collect(context.Background(), rc); err != nil || len(sigs) != 0 {
			t.Errorf("%s: %v %v", name, sigs, err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := New().Collect(ctx, devtest.Humans()[0].RC); err == nil {
		t.Error("cancelled context must return an error")
	}
}

func TestSoftwareRenderer(t *testing.T) {
	base := devtest.Humans()[0].RC
	tests := []struct {
		renderer string
		want     float64 // 0 = no signal
	}{
		{"ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero) (0x0000C0DE)), SwiftShader driver)", 1.0},
		{"Google SwiftShader", 1.0},
		{"llvmpipe (LLVM 15.0.7, 256 bits)", 0.85},
		{"softpipe", 0.9},
		{"Mesa OffScreen", 0.9},
		{"Software Rasterizer", 0.85},
		{"ANGLE (Microsoft, Microsoft Basic Render Driver Direct3D11 vs_5_0 ps_5_0, D3D11)", 0.35},
		{"VMware SVGA 3D", 0.3},
		{"ANGLE (VMware, SVGA3D; build: RELEASE; LLVM;, OpenGL)", 0.3},
		{"VirtualBox Graphics Adapter", 0.3},
		{"Parallels Display Adapter", 0.3},
		{"ANGLE (Intel, Intel(R) Iris(R) Xe Graphics (0x00009A49) Direct3D11 vs_5_0 ps_5_0, D3D11)", 0},
		{"Apple GPU", 0},
		{"ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)", 0},
		{"Mesa Intel(R) UHD Graphics 620 (KBL GT2)", 0},
		{"", 0},
	}
	for _, tc := range tests {
		t.Run(tc.renderer, func(t *testing.T) {
			rc := *base
			sd := *base.Sensor
			l4 := *base.Sensor.L4
			wg := *l4.WebGL
			wg.Renderer = tc.renderer
			l4.WebGL, sd.L4, rc.Sensor = &wg, &l4, &sd
			s := find(collect(t, &rc), IDSoftwareRenderer)
			switch {
			case tc.want == 0 && s != nil:
				t.Fatalf("unexpected signal %+v", s)
			case tc.want > 0 && (s == nil || s.Score != tc.want):
				t.Fatalf("want score %v, got %+v", tc.want, s)
			}
		})
	}
	// every table row fires on its own substring and VM rows weigh less than SwiftShader
	for _, r := range softwareRenderers {
		l4 := &signal.SensorL4{WebGL: &signal.SensorWebGL{Renderer: "X " + r.sub + " Y"}}
		s, ok := softwareRenderer(l4)
		if !ok || s.Score < r.score {
			t.Errorf("row %q not matched: %+v", r.sub, s)
		}
		if r.score > 1 || r.score <= 0 || r.src == "" || r.name == "" {
			t.Errorf("row %q malformed", r.sub)
		}
	}
	var swift, vm float64
	for _, r := range softwareRenderers {
		switch r.name {
		case "SwiftShader":
			swift = r.score
		case "VMware SVGA":
			vm = r.score
		}
	}
	if !(vm < swift) {
		t.Error("VM renderers must weigh less than SwiftShader")
	}
	// WebGPU adapter strings count too
	s, ok := softwareRenderer(&signal.SensorL4{WebGPU: &signal.SensorWebGPU{Vendor: "google", Arch: "swiftshader"}})
	if !ok || s.Score != 1 {
		t.Errorf("webgpu swiftshader: %+v", s)
	}
}

func TestCanvasNoise(t *testing.T) {
	rc := devtest.Humans()[0].RC
	rc.Sensor.L4.Canvas.Noise = devtest.P(true)
	s := find(collect(t, rc), IDCanvasNoise)
	if s == nil || s.Score != 1 {
		t.Fatalf("noise signal missing: %+v", s)
	}
	rc.Sensor.L4.Canvas.Noise = nil
	if find(collect(t, rc), IDCanvasNoise) != nil {
		t.Fatal("absent noise must be neutral")
	}
}

type hwCase struct {
	name string
	ua   string
	mut  func(l4 *signal.SensorL4)
	rule string // "" = must not fire
}

func TestHWImplausibleRows(t *testing.T) {
	tests := []hwCase{
		{"ios touch0", devtest.IPhoneUA, func(l *signal.SensorL4) { l.HW = &signal.SensorHW{Touch: devtest.P(0)} }, "touch0_ios"},
		{"ios touch5", devtest.IPhoneUA, func(l *signal.SensorL4) { l.HW = &signal.SensorHW{Touch: devtest.P(5)} }, ""},
		{"android phone touch0", "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/131.0.0.0 Mobile Safari/537.36", func(l *signal.SensorL4) { l.HW = &signal.SensorHW{Touch: devtest.P(0)} }, "touch0_android_phone"},
		{"desktop touch0", devtest.ChromeWinUA, func(l *signal.SensorL4) { l.HW = &signal.SensorHW{Touch: devtest.P(0)} }, ""},
		{"cores 1 windows", devtest.ChromeWinUA, func(l *signal.SensorL4) { l.HW = &signal.SensorHW{Cores: devtest.P(1)} }, "cores1_desktop"},
		{"cores 1 macos", devtest.SafariMacUA, func(l *signal.SensorL4) { l.HW = &signal.SensorHW{Cores: devtest.P(1)} }, "cores1_desktop"},
		{"cores 1 android ok", "Mozilla/5.0 (Linux; Android 9; Go) Chrome/90.0 Mobile Safari/537.36", func(l *signal.SensorL4) { l.HW = &signal.SensorHW{Cores: devtest.P(1)} }, ""},
		{"cores 2", devtest.ChromeWinUA, func(l *signal.SensorL4) { l.HW = &signal.SensorHW{Cores: devtest.P(2)} }, ""},
		{"cores 0", devtest.ChromeWinUA, func(l *signal.SensorL4) { l.HW = &signal.SensorHW{Cores: devtest.P(0)} }, "cores_range"},
		{"cores 1024", devtest.ChromeWinUA, func(l *signal.SensorL4) { l.HW = &signal.SensorHW{Cores: devtest.P(1024)} }, "cores_range"},
		{"mem 16 real chromium", devtest.ChromeWinUA, func(l *signal.SensorL4) { l.HW = &signal.SensorHW{Mem: devtest.P(16.0)} }, ""},
		{"mem 8", devtest.ChromeWinUA, func(l *signal.SensorL4) { l.HW = &signal.SensorHW{Mem: devtest.P(8.0)} }, ""},
		{"mem 0.25", devtest.ChromeWinUA, func(l *signal.SensorL4) { l.HW = &signal.SensorHW{Mem: devtest.P(0.25)} }, ""},
		{"mem 12 not a bucket", devtest.ChromeWinUA, func(l *signal.SensorL4) { l.HW = &signal.SensorHW{Mem: devtest.P(12.0)} }, "mem_not_bucket"},
		{"mem on firefox ua", devtest.FirefoxWinUA, func(l *signal.SensorL4) { l.HW = &signal.SensorHW{Mem: devtest.P(8.0)} }, "mem_on_non_chromium"},
		{"mem on safari ua", devtest.IPhoneUA, func(l *signal.SensorL4) { l.HW = &signal.SensorHW{Mem: devtest.P(4.0)} }, "mem_on_non_chromium"},
		{"battery on firefox ua", devtest.FirefoxWinUA, func(l *signal.SensorL4) { l.HW = &signal.SensorHW{Battery: devtest.P(true)} }, "battery_api_on_non_chromium"},
		{"battery false firefox", devtest.FirefoxWinUA, func(l *signal.SensorL4) { l.HW = &signal.SensorHW{Battery: devtest.P(false)} }, ""},
		{"battery on chrome", devtest.ChromeWinUA, func(l *signal.SensorL4) { l.HW = &signal.SensorHW{Battery: devtest.P(true)} }, ""},
		{"dpr 1 iphone", devtest.IPhoneUA, func(l *signal.SensorL4) { l.Screen = &signal.SensorScreen{DPR: devtest.P(1.0)} }, "dpr1_iphone"},
		{"dpr 3 iphone", devtest.IPhoneUA, func(l *signal.SensorL4) { l.Screen = &signal.SensorScreen{DPR: devtest.P(3.0)} }, ""},
		{"dpr 1 ipad", "Mozilla/5.0 (iPad; CPU OS 17_5 like Mac OS X) AppleWebKit/605.1.15 Version/17.5 Mobile/15E148 Safari/604.1", func(l *signal.SensorL4) { l.Screen = &signal.SensorScreen{DPR: devtest.P(1.0)} }, "dpr1_ipad"},
		{"dpr 1 desktop", devtest.ChromeWinUA, func(l *signal.SensorL4) { l.Screen = &signal.SensorScreen{DPR: devtest.P(1.0)} }, ""},
		{"dpr 0", devtest.ChromeWinUA, func(l *signal.SensorL4) { l.Screen = &signal.SensorScreen{DPR: devtest.P(0.0)} }, "dpr_range"},
		{"dpr 20", devtest.ChromeWinUA, func(l *signal.SensorL4) { l.Screen = &signal.SensorScreen{DPR: devtest.P(20.0)} }, "dpr_range"},
		{"screen zero", devtest.ChromeWinUA, func(l *signal.SensorL4) { l.Screen = &signal.SensorScreen{W: devtest.P(0), H: devtest.P(0)} }, "screen_zero"},
		{"window exceeds screen w", devtest.ChromeWinUA, func(l *signal.SensorL4) {
			l.Screen = &signal.SensorScreen{W: devtest.P(1000), H: devtest.P(800), IW: devtest.P(1500), IH: devtest.P(700)}
		}, "window_exceeds_screen"},
		{"window exceeds screen h", devtest.ChromeWinUA, func(l *signal.SensorL4) {
			l.Screen = &signal.SensorScreen{W: devtest.P(1000), H: devtest.P(800), IW: devtest.P(900), IH: devtest.P(1100)}
		}, "window_exceeds_screen"},
		{"window equals screen", devtest.ChromeWinUA, func(l *signal.SensorL4) {
			l.Screen = &signal.SensorScreen{W: devtest.P(1280), H: devtest.P(720), IW: devtest.P(1280), IH: devtest.P(720)}
		}, ""},
		{"window slightly larger", devtest.ChromeWinUA, func(l *signal.SensorL4) {
			l.Screen = &signal.SensorScreen{W: devtest.P(1000), H: devtest.P(800), IW: devtest.P(1100), IH: devtest.P(850)}
		}, ""},
		{"webgpu apple on windows", devtest.ChromeWinUA, func(l *signal.SensorL4) { l.WebGPU = &signal.SensorWebGPU{Vendor: "apple"} }, "webgpu_apple_on_non_apple"},
		{"webgpu apple on mac", devtest.SafariMacUA, func(l *signal.SensorL4) { l.WebGPU = &signal.SensorWebGPU{Vendor: "apple"} }, ""},
		{"webgpu intel on windows", devtest.ChromeWinUA, func(l *signal.SensorL4) { l.WebGPU = &signal.SensorWebGPU{Vendor: "intel"} }, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rc := &signal.RequestContext{UserAgent: tc.ua, Sensor: &signal.SensorData{L4: &signal.SensorL4{}}}
			tc.mut(rc.Sensor.L4)
			s := find(collect(t, rc), IDHWImplausible)
			if tc.rule == "" {
				if s != nil {
					t.Fatalf("unexpected %+v", s)
				}
				return
			}
			if s == nil || s.Evidence["rules"] != tc.rule {
				t.Fatalf("want rule %s, got %+v", tc.rule, s)
			}
		})
	}
	// several rules: score = max + 0.1 per extra, capped at 1
	rc := &signal.RequestContext{UserAgent: devtest.IPhoneUA, Sensor: &signal.SensorData{L4: &signal.SensorL4{
		HW: &signal.SensorHW{Touch: devtest.P(0)}, Screen: &signal.SensorScreen{DPR: devtest.P(1.0)}}}}
	s := find(collect(t, rc), IDHWImplausible)
	if s == nil || s.Score != 1 || s.Evidence["count"] != "2" {
		t.Fatalf("combined: %+v", s)
	}
	// OS falls back to the enrichment when the UA is unparseable
	rc = &signal.RequestContext{UserAgent: "x", Enrich: signal.Enrichment{Device: signal.DeviceInfo{OS: "windows"}},
		Sensor: &signal.SensorData{L4: &signal.SensorL4{HW: &signal.SensorHW{Cores: devtest.P(1)}}}}
	if find(collect(t, rc), IDHWImplausible) == nil {
		t.Fatal("enrichment OS fallback")
	}
	// JS UA is used when no HTTP UA exists
	rc = &signal.RequestContext{Sensor: &signal.SensorData{L5: &signal.SensorL5{UA: devtest.IPhoneUA}, L4: &signal.SensorL4{HW: &signal.SensorHW{Touch: devtest.P(0)}}}}
	if find(collect(t, rc), IDHWImplausible) == nil {
		t.Fatal("JS UA fallback")
	}
	rc = &signal.RequestContext{Headers: []signal.Header{{Name: "User-Agent", Value: devtest.IPhoneUA}}, Sensor: &signal.SensorData{L4: &signal.SensorL4{HW: &signal.SensorHW{Touch: devtest.P(0)}}}}
	if find(collect(t, rc), IDHWImplausible) == nil {
		t.Fatal("header UA fallback")
	}
}

func TestOSFromEnrich(t *testing.T) {
	for in, want := range map[string]string{"ios": "ios", "android": "android", "windows": "windows", "macos": "macos", "linux": "linux", "chromeos": "chromeos", "other": ""} {
		if got := osFromEnrich(in); got != want {
			t.Errorf("%s -> %q", in, got)
		}
	}
}

func TestFontsRows(t *testing.T) {
	for name, tc := range map[string]struct {
		ua    string
		found []string
		want  bool
	}{
		"windows with windows fonts":     {devtest.ChromeWinUA, devtest.WinFonts, false},
		"windows with linux fonts":       {devtest.ChromeWinUA, devtest.LinuxFonts, true},
		"windows with mac fonts":         {devtest.ChromeWinUA, devtest.MacFonts, true},
		"windows one stray linux font":   {devtest.ChromeWinUA, []string{"Arial", "Ubuntu"}, false},
		"windows with only shared fonts": {devtest.ChromeWinUA, []string{"Arial", "Verdana", "Helvetica"}, false},
		"windows mixed (native present)": {devtest.ChromeWinUA, []string{"Segoe UI", "DejaVu Sans", "Liberation Sans", "Ubuntu"}, false},
		"mac with mac fonts":             {devtest.SafariMacUA, devtest.MacFonts, false},
		"mac with windows fonts":         {devtest.SafariMacUA, devtest.WinFonts, true},
		"mac with linux fonts":           {devtest.SafariMacUA, devtest.LinuxFonts, true},
		"mac protection set":             {devtest.SafariMacUA, []string{"Helvetica", "Arial"}, false},
		"ios with mac fonts":             {devtest.IPhoneUA, []string{"Helvetica Neue", "Menlo", "Avenir"}, false},
		"ios with windows fonts":         {devtest.IPhoneUA, devtest.WinFonts, true},
		"linux with linux fonts":         {"Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/128.0", devtest.LinuxFonts, false},
		"linux with windows fonts":       {"Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/128.0", devtest.WinFonts, true},
		"android with android fonts":     {"Mozilla/5.0 (Linux; Android 14; Pixel 8) Chrome/131.0.0.0 Mobile Safari/537.36", devtest.AndroidFonts, false},
		"android with windows fonts":     {"Mozilla/5.0 (Linux; Android 14; Pixel 8) Chrome/131.0.0.0 Mobile Safari/537.36", devtest.WinFonts, true},
		"android noto only":              {"Mozilla/5.0 (Linux; Android 14; Pixel 8) Chrome/131.0.0.0 Mobile Safari/537.36", []string{"Noto Sans", "Noto Color Emoji"}, false},
		"chromeos with noto":             {"Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) Chrome/131.0.0.0 Safari/537.36", []string{"Noto Sans", "Roboto"}, false},
		"no fonts":                       {devtest.ChromeWinUA, nil, false},
		"unknown ua":                     {"curl/8", devtest.LinuxFonts, false},
	} {
		t.Run(name, func(t *testing.T) {
			rc := &signal.RequestContext{UserAgent: tc.ua, Sensor: &signal.SensorData{L4: &signal.SensorL4{Fonts: &signal.SensorFonts{Found: tc.found}}}}
			if got := find(collect(t, rc), IDFontsMismatch) != nil; got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
	for name, m := range fontOS {
		if m == 0 || name == "" {
			t.Errorf("bad font row %q", name)
		}
	}
}

func TestWebRTC(t *testing.T) {
	v6 := netip.MustParseAddr("2001:db8:1:2::10")
	tests := []struct {
		name    string
		client  netip.Addr
		ips     []string
		private bool
		want    bool
	}{
		{"same ip", netip.MustParseAddr("203.0.113.7"), []string{"203.0.113.7"}, false, false},
		{"different ip", netip.MustParseAddr("203.0.113.7"), []string{"198.51.100.2"}, false, true},
		{"one of two matches", netip.MustParseAddr("203.0.113.7"), []string{"198.51.100.2", "203.0.113.7"}, false, false},
		{"empty list", netip.MustParseAddr("203.0.113.7"), nil, false, false},
		{"private candidate only", netip.MustParseAddr("203.0.113.7"), []string{"10.0.0.5", "192.168.1.4"}, false, false},
		{"cgnat candidate only", netip.MustParseAddr("203.0.113.7"), []string{"100.64.3.3"}, false, false},
		{"linklocal and loopback", netip.MustParseAddr("203.0.113.7"), []string{"169.254.1.1", "127.0.0.1"}, false, false},
		{"ula v6 candidate", netip.MustParseAddr("203.0.113.7"), []string{"fd12::1"}, false, false},
		{"v6 candidate for v4 client", netip.MustParseAddr("203.0.113.7"), []string{"2001:db8::99"}, false, false},
		{"v4 candidate for v6 client", v6, []string{"203.0.113.7"}, false, false},
		{"v6 same /64", v6, []string{"2001:db8:1:2::abcd"}, false, false},
		{"v6 other /64", v6, []string{"2001:db8:9:9::1"}, false, true},
		{"mapped client", netip.MustParseAddr("::ffff:203.0.113.7"), []string{"203.0.113.7"}, false, false},
		{"private client", netip.MustParseAddr("192.168.1.10"), []string{"203.0.113.7"}, false, false},
		{"cgnat client", netip.MustParseAddr("100.70.1.1"), []string{"203.0.113.7"}, false, false},
		{"enrich private", netip.MustParseAddr("203.0.113.7"), []string{"198.51.100.2"}, true, false},
		{"invalid client", netip.Addr{}, []string{"198.51.100.2"}, false, false},
		{"garbage candidate", netip.MustParseAddr("203.0.113.7"), []string{"not-an-ip"}, false, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rc := &signal.RequestContext{ClientIP: tc.client, Enrich: signal.Enrichment{IsPrivate: tc.private},
				Sensor: &signal.SensorData{L4: &signal.SensorL4{WebRTC: &signal.SensorWebRTC{PublicIPs: tc.ips}}}}
			s := find(collect(t, rc), IDWebRTCMismatch)
			if (s != nil) != tc.want {
				t.Fatalf("got %+v want %v", s, tc.want)
			}
			if s != nil {
				for _, v := range s.Evidence {
					for _, ip := range tc.ips {
						if v == ip {
							t.Fatal("raw IP leaked into evidence")
						}
					}
				}
				if fmt.Sprint(s.Detail) == "" {
					t.Fatal("detail")
				}
			}
		})
	}
}

func TestGuardrailHumans(t *testing.T) {
	for _, hc := range devtest.Humans() {
		t.Run(hc.Name, func(t *testing.T) {
			sigs := collect(t, hc.RC)
			pts := devtest.Points(sigs, Defs())
			if r := devtest.Risk(pts); r >= devtest.BalancedChallenge {
				t.Fatalf("human reaches Challenge: risk %.1f, signals %v", r, devtest.IDs(sigs))
			}
			for _, s := range sigs {
				if r := devtest.Risk(devtest.Points([]signal.Signal{s}, Defs())); r >= devtest.BalancedBot {
					t.Fatalf("%s alone reaches Bot (%.1f)", s.ID, r)
				}
				if s.Score < 0 || s.Score > 1 || s.Confidence < 0 || s.Confidence > 1 || s.Layer != signal.LayerDevice {
					t.Fatalf("bad signal %+v", s)
				}
			}
		})
	}
}

func TestSpoofsCaught(t *testing.T) {
	for _, sc := range devtest.Spoofs() {
		var want []string
		for _, id := range sc.Want {
			if len(id) > 2 && id[:2] == "l4" {
				want = append(want, id)
			}
		}
		if len(want) == 0 {
			continue
		}
		t.Run(sc.Name, func(t *testing.T) {
			got := devtest.IDs(collect(t, sc.RC))
			for _, id := range want {
				if !slices.Contains(got, id) {
					t.Errorf("missing %s (got %v)", id, got)
				}
			}
		})
	}
}

// Real payloads captured by the T-021 sensor (Playwright 1.65 defaults).
func TestRealFixtures(t *testing.T) {
	want := map[string][]string{
		"chromium-headless":      {IDSoftwareRenderer},
		"chromium-headless.full": {IDSoftwareRenderer},
		// Playwright WebKit on Windows: Windows fonts under a Mac UA.
		"webkit-headed.full":   {IDFontsMismatch},
		"webkit-headless.full": {IDFontsMismatch},
	}
	cases := devtest.Fixtures()
	if len(cases) != 12 {
		t.Fatalf("fixtures = %d", len(cases))
	}
	for _, fc := range cases {
		t.Run(fc.Name, func(t *testing.T) {
			sigs := collect(t, fc.RC)
			got := devtest.IDs(sigs)
			if w := want[fc.Name]; !slices.Equal(got, w) && (len(got) != 0 || len(w) != 0) {
				t.Fatalf("signals = %v, want %v", got, w)
			}
		})
	}
}
