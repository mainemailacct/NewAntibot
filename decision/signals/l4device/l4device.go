// Package l4device emits the sensor-phase L4 device signals: software
// renderers, canvas noise, impossible hardware profiles, font/OS mismatches and
// WebRTC public-IP mismatches (architecture 15.3, 15.9). All checks treat a
// missing probe as neutral. See README.md for every rule, weight and the
// false-positive reasoning.
package l4device

import (
	"bytes"
	"context"
	"net/netip"
	"strconv"
	"strings"

	"antibot/decision/signal"
	"antibot/decision/signals/l4device/claim"
)

// Signal IDs.
const (
	IDSoftwareRenderer = "l4.gpu.software_renderer"
	IDCanvasNoise      = "l4.canvas.noise"
	IDHWImplausible    = "l4.hw.implausible"
	IDFontsMismatch    = "l4.fonts.platform_mismatch"
	IDWebRTCMismatch   = "l4.webrtc.ip_mismatch"
)

var defs = []signal.Def{
	{ID: IDSoftwareRenderer, Layer: signal.LayerDevice, DefaultWeight: 2.5, Category: signal.CatHeadless, Description: "WebGL/WebGPU renderer is a software rasteriser (SwiftShader, llvmpipe) or a VM/RDP adapter"},
	{ID: IDCanvasNoise, Layer: signal.LayerDevice, DefaultWeight: 0.5, Category: signal.CatAutomationTool, Description: "Two identical canvas renders differ (randomised canvas; also Brave farbling and Firefox RFP)"},
	{ID: IDHWImplausible, Layer: signal.LayerDevice, DefaultWeight: 2.0, Category: signal.CatUnknownBot, Description: "Hardware/screen profile is impossible for the claimed device"},
	{ID: IDFontsMismatch, Layer: signal.LayerDevice, DefaultWeight: 2.0, Category: signal.CatUnknownBot, Description: "Installed fonts belong to a different OS than the claimed one"},
	{ID: IDWebRTCMismatch, Layer: signal.LayerDevice, DefaultWeight: 1.8, Category: signal.CatProxy, Description: "WebRTC public address differs from the HTTP client address"},
}

// Defs returns the signal Defs of the L4 device collector (catalogue generator).
func Defs() []signal.Def { return append([]signal.Def(nil), defs...) }

type collector struct{}

// New returns the sensor-phase L4 device collector.
func New() signal.Collector { return collector{} }

func (collector) Name() string { return "l4device" }

// Inline marks the collector as CPU-only: the engine runs it without a timeout (T-027b).
func (collector) Inline() bool           { return true }
func (collector) Layer() signal.Layer    { return signal.LayerDevice }
func (collector) Defs() []signal.Def     { return Defs() }
func (collector) Phases() []signal.Phase { return []signal.Phase{signal.PhaseSensor} }

// Collect implements signal.Collector.
func (collector) Collect(ctx context.Context, rc *signal.RequestContext) ([]signal.Signal, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if rc == nil || rc.Sensor == nil || rc.Sensor.L4 == nil {
		return nil, nil
	}
	l4 := rc.Sensor.L4
	var out []signal.Signal
	if s, ok := softwareRenderer(l4); ok {
		out = append(out, s)
	}
	if l4.Canvas != nil && l4.Canvas.Noise != nil && *l4.Canvas.Noise {
		out = append(out, signal.Signal{ID: IDCanvasNoise, Layer: signal.LayerDevice, Score: 1, Confidence: 0.7,
			Detail: "canvas renders differ between two identical draws"})
	}
	cl := claim.Parse(claimedUA(rc))
	if cl.OS == "" {
		cl.OS = osFromEnrich(rc.Enrich.Device.OS)
	}
	if s, ok := hwImplausible(l4, cl); ok {
		out = append(out, s)
	}
	if s, ok := fontsMismatch(l4.Fonts, cl); ok {
		out = append(out, s)
	}
	if s, ok := webrtcMismatch(l4.WebRTC, rc); ok {
		out = append(out, s)
	}
	return out, nil
}

// claimedUA is the User-Agent the device claims: the HTTP one, else the JS one.
func claimedUA(rc *signal.RequestContext) string {
	if rc.UserAgent != "" {
		return rc.UserAgent
	}
	for _, h := range rc.Headers {
		if strings.EqualFold(h.Name, "user-agent") {
			return h.Value
		}
	}
	if rc.Sensor != nil && rc.Sensor.L5 != nil {
		return rc.Sensor.L5.UA
	}
	return ""
}

func osFromEnrich(os string) string {
	switch os {
	case "ios":
		return claim.IOS
	case "android":
		return claim.Android
	case "windows":
		return claim.Windows
	case "macos":
		return claim.MacOS
	case "linux":
		return claim.Linux
	case "chromeos":
		return claim.ChromeOS
	}
	return ""
}

func softwareRenderer(l4 *signal.SensorL4) (signal.Signal, bool) {
	var best *rendererRow
	var buf [160]byte // lower-cased copy on the stack; bytes.Contains is SIMD-accelerated
	scan := func(s string) {
		if s == "" {
			return
		}
		low := buf[:0]
		for i := 0; i < len(s); i++ {
			c := s[i]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			low = append(low, c)
		}
		for i := range softwareRenderers {
			r := &softwareRenderers[i]
			if (best == nil || r.score > best.score) && bytes.Contains(low, r.subB) {
				best = r
			}
		}
	}
	if l4.WebGL != nil {
		scan(l4.WebGL.Renderer)
		scan(l4.WebGL.Vendor)
	}
	if l4.WebGPU != nil {
		scan(l4.WebGPU.Arch)
		scan(l4.WebGPU.Vendor)
	}
	if best == nil {
		return signal.Signal{}, false
	}
	return signal.Signal{ID: IDSoftwareRenderer, Layer: signal.LayerDevice, Score: best.score, Confidence: 0.95,
		Detail: "software or virtual GPU renderer: " + best.name, Evidence: map[string]string{"renderer": best.name}}, true
}

// hwImplausible applies the data-driven impossibility rules; the score is the
// strongest rule plus 0.1 for every further rule.
func hwImplausible(l4 *signal.SensorL4, cl claim.Claim) (signal.Signal, bool) {
	var (
		best  float64
		n     int
		names [8]string
	)
	hit := func(name string, score float64) {
		if n < len(names) {
			names[n] = name
		}
		n++
		if score > best {
			best = score
		}
	}
	hw, sc := l4.HW, l4.Screen
	if hw != nil {
		if hw.Touch != nil {
			t := *hw.Touch
			switch {
			case cl.OS == claim.IOS && t == 0:
				hit("touch0_ios", 0.9)
			case cl.OS == claim.Android && cl.Phone && t == 0:
				hit("touch0_android_phone", 0.6)
			}
		}
		if hw.Cores != nil {
			c := *hw.Cores
			switch {
			case c <= 0 || c > 256:
				hit("cores_range", 0.7)
			case c == 1 && (cl.OS == claim.Windows || cl.OS == claim.MacOS):
				hit("cores1_desktop", 0.45)
			}
		}
		if hw.Mem != nil {
			// deviceMemory is a power-of-two bucket. The spec caps at 8, but real
			// Chromium 159 reports 16 (T-021 fixtures), so only non-bucket values
			// and Gecko/WebKit claims (no deviceMemory API) are evidence.
			switch m := *hw.Mem; {
			case !memBucket(m):
				hit("mem_not_bucket", 0.6)
			case cl.Engine == claim.Gecko || cl.Engine == claim.WebKit:
				hit("mem_on_non_chromium", 0.8)
			}
		}
		if hw.Battery != nil && *hw.Battery && (cl.Engine == claim.Gecko || cl.Engine == claim.WebKit) {
			hit("battery_api_on_non_chromium", 0.6) // getBattery exists only in Chromium
		}
	}
	if sc != nil {
		if sc.DPR != nil {
			d := *sc.DPR
			switch {
			case d <= 0 || d > 8:
				hit("dpr_range", 0.7)
			case d == 1 && cl.OS == claim.IOS && cl.Phone:
				hit("dpr1_iphone", 0.9)
			case d == 1 && cl.OS == claim.IOS && cl.Tablet:
				hit("dpr1_ipad", 0.8)
			}
		}
		if sc.W != nil && sc.H != nil && (*sc.W <= 0 || *sc.H <= 0) {
			hit("screen_zero", 0.7)
		}
		// Window larger than the screen: browser zoom-out and spanning windows
		// do this for real users, so a clear (>25 %) overshoot only scores 0.45.
		if sc.W != nil && sc.IW != nil && *sc.W > 0 && *sc.IW*4 > *sc.W*5 ||
			sc.H != nil && sc.IH != nil && *sc.H > 0 && *sc.IH*4 > *sc.H*5 {
			hit("window_exceeds_screen", 0.45)
		}
	}
	if l4.WebGPU != nil && claim.ContainsFold(l4.WebGPU.Vendor, "apple") &&
		(cl.OS == claim.Windows || cl.OS == claim.Linux || cl.OS == claim.Android) {
		hit("webgpu_apple_on_non_apple", 0.8)
	}
	if n == 0 {
		return signal.Signal{}, false
	}
	score := best + 0.1*float64(n-1)
	if score > 1 {
		score = 1
	}
	k := n
	if k > len(names) {
		k = len(names)
	}
	return signal.Signal{ID: IDHWImplausible, Layer: signal.LayerDevice, Score: score, Confidence: 0.85,
		Detail:   "implausible hardware profile for the claimed device",
		Evidence: map[string]string{"rules": strings.Join(names[:k], ","), "count": strconv.Itoa(n)}}, true
}

func memBucket(m float64) bool {
	switch m {
	case 0.25, 0.5, 1, 2, 4, 8, 16, 32, 64:
		return true
	}
	return false
}

// fontsMismatch flags a device whose OS-exclusive fonts all belong to another
// OS: no exclusive font of the claimed OS and at least two of another.
func fontsMismatch(f *signal.SensorFonts, cl claim.Claim) (signal.Signal, bool) {
	if f == nil || len(f.Found) == 0 || cl.OS == "" {
		return signal.Signal{}, false
	}
	var mine uint8
	switch cl.OS {
	case claim.Windows:
		mine = osWin
	case claim.MacOS, claim.IOS:
		mine = osMac
	case claim.Linux, claim.ChromeOS:
		mine = osLinux | osAndroid // ChromeOS ships Noto/Roboto; stay conservative
	case claim.Android:
		mine = osAndroid
	}
	native, alien := 0, 0
	for _, name := range f.Found {
		m, ok := fontOS[name]
		switch {
		case !ok:
		case m&mine != 0:
			native++
		default:
			alien++
		}
	}
	if native != 0 || alien < 2 {
		return signal.Signal{}, false
	}
	return signal.Signal{ID: IDFontsMismatch, Layer: signal.LayerDevice, Score: 0.9, Confidence: 0.85,
		Detail:   "fonts belong to a different OS than the claimed " + cl.OS,
		Evidence: map[string]string{"claimedOS": cl.OS, "alienFonts": strconv.Itoa(alien)}}, true
}

// webrtcMismatch: a srflx public address in the client's address family that is
// not the HTTP client address (IPv6 compared by /64: privacy addresses rotate
// within a prefix). Private/CGNAT/loopback addresses and an empty list are ignored.
func webrtcMismatch(w *signal.SensorWebRTC, rc *signal.RequestContext) (signal.Signal, bool) {
	if w == nil || len(w.PublicIPs) == 0 || !rc.ClientIP.IsValid() || rc.Enrich.IsPrivate || isLocalAddr(rc.ClientIP) {
		return signal.Signal{}, false
	}
	cip := rc.ClientIP.Unmap()
	comparable, matched := 0, false
	for _, s := range w.PublicIPs {
		ip, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		ip = ip.Unmap()
		if ip.Is4() != cip.Is4() || isLocalAddr(ip) {
			continue
		}
		comparable++
		if ip == cip || ip.Is6() && samePrefix64(ip, cip) {
			matched = true
		}
	}
	if comparable == 0 || matched {
		return signal.Signal{}, false
	}
	return signal.Signal{ID: IDWebRTCMismatch, Layer: signal.LayerDevice, Score: 1, Confidence: 0.8,
		Detail:   "WebRTC public address differs from the HTTP client address",
		Evidence: map[string]string{"candidates": strconv.Itoa(comparable)}}, true // never the raw IPs
}

func samePrefix64(a, b netip.Addr) bool {
	pa, err1 := a.Prefix(64)
	pb, err2 := b.Prefix(64)
	return err1 == nil && err2 == nil && pa == pb
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func isLocalAddr(a netip.Addr) bool {
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() || a.IsMulticast() || cgnat.Contains(a)
}
