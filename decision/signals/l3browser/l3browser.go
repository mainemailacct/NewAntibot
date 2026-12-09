// Package l3browser implements the sensor-phase layer-3 (browser integrity)
// collector: automation flags and globals, CDP side effects, tampered natives,
// headless artefacts, iframe/WASM consistency and the sensor transport state.
// See README.md for every rule, weight and its false-positive reasoning.
package l3browser

import (
	"context"
	"fmt"
	"strings"

	"antibot/decision/signal"
	"antibot/decision/signals/l1tls"
)

// Signal IDs.
const (
	IDWebdriver  = "l3.auto.webdriver"
	IDGlobals    = "l3.auto.globals"
	IDCDP        = "l3.auto.cdp"
	IDTamper     = "l3.tamper.native"
	IDHeadless   = "l3.headless.artifacts"
	IDIframe     = "l3.iframe.inconsistent"
	IDWasm       = "l3.wasm.anomaly"
	IDNoJS       = "l3.sensor.no_js"
	IDNoWebCrypt = "l3.sensor.no_webcrypto"
	IDInvalid    = "l3.sensor.invalid"
	IDIncomplete = "l3.sensor.incomplete"
)

var defs = []signal.Def{
	{ID: IDWebdriver, Layer: signal.LayerBrowser, DefaultWeight: 4.0, Category: signal.CatAutomationTool, Veto: signal.VetoBot,
		Description: "navigator.webdriver is true (WebDriver-controlled browser)"},
	{ID: IDGlobals, Layer: signal.LayerBrowser, DefaultWeight: 3.5, Category: signal.CatAutomationTool, Veto: signal.VetoBot,
		Description: "Automation-framework globals present (cdc_*, __playwright*, callPhantom, ...); veto only for framework-specific names"},
	{ID: IDCDP, Layer: signal.LayerBrowser, DefaultWeight: 2.0, Category: signal.CatHeadless,
		Description: "DevTools-protocol side effect detected (Runtime.enable / console serialisation probe); open DevTools also triggers it"},
	{ID: IDTamper, Layer: signal.LayerBrowser, DefaultWeight: 1.2, Category: signal.CatUnknownBot,
		Description: "Browser API functions or descriptors look non-native (stealth patching; some privacy extensions do this too)"},
	{ID: IDHeadless, Layer: signal.LayerBrowser, DefaultWeight: 2.5, Category: signal.CatHeadless,
		Description: "Headless-browser artefacts evaluated against the browser the UA claims (window.chrome, plugins, permission contradiction, zero outer size)"},
	{ID: IDIframe, Layer: signal.LayerBrowser, DefaultWeight: 1.8, Category: signal.CatUnknownBot,
		Description: "A fresh same-origin iframe reports different navigator/screen/WebGL values than the top frame (per-frame spoofing)"},
	{ID: IDWasm, Layer: signal.LayerBrowser, DefaultWeight: 1.0, Category: signal.CatUnknownBot,
		Description: "WebAssembly unavailable or its timing/fingerprint drifts (emulated runtime); lockdown modes also disable WASM"},
	{ID: IDNoJS, Layer: signal.LayerBrowser, DefaultWeight: 2.0, Category: signal.CatUnknownBot,
		Description: "The visitor did not run JavaScript on the sensor page and continued through the no-JS link"},
	{ID: IDNoWebCrypt, Layer: signal.LayerBrowser, DefaultWeight: 0.8, Category: signal.CatUnknownBot,
		Description: "The sensor ran without WebCrypto (very old browser or insecure context) and sent its payload unencrypted"},
	{ID: IDInvalid, Layer: signal.LayerBrowser, DefaultWeight: 4.0, Category: signal.CatUnknownBot, Veto: signal.VetoBot,
		Description: "Sensor ticket missing/consumed/expired or payload undecryptable/schema-invalid (replay or forged request)"},
	{ID: IDIncomplete, Layer: signal.LayerBrowser, DefaultWeight: 2.0, Category: signal.CatUnknownBot,
		Description: "The sensor reported a failure, or answered with most browser-integrity probes missing"},
}

// Defs returns the signal Defs (used by the catalogue generator).
func Defs() []signal.Def { return append([]signal.Def(nil), defs...) }

type collector struct{}

// New returns the sensor-phase L3 browser collector.
func New() signal.Collector { return collector{} }

func (collector) Name() string { return "l3browser" }

// Inline marks the collector as CPU-only: the engine runs it without a timeout (T-027b).
func (collector) Inline() bool           { return true }
func (collector) Layer() signal.Layer    { return signal.LayerBrowser }
func (collector) Defs() []signal.Def     { return Defs() }
func (collector) Phases() []signal.Phase { return []signal.Phase{signal.PhaseSensor} }

func sig(id string, score, conf float64, detail string) signal.Signal {
	return signal.Signal{ID: id, Layer: signal.LayerBrowser, Score: score, Confidence: conf, Detail: detail}
}

// Collect implements signal.Collector.
func (collector) Collect(_ context.Context, rc *signal.RequestContext) ([]signal.Signal, error) {
	if rc == nil {
		return nil, nil
	}
	status := rc.Attrs[signal.AttrSensorStatus]
	switch status {
	case signal.SensorStatusInvalid:
		s := sig(IDInvalid, 1, 1, "Sensor ticket or payload invalid")
		s.Veto = signal.VetoBot
		return []signal.Signal{s}, nil
	case signal.SensorStatusNoJS:
		return []signal.Signal{sig(IDNoJS, 1, 1, "JavaScript did not run on the sensor page")}, nil
	case signal.SensorStatusError:
		return []signal.Signal{sig(IDIncomplete, 1, 0.75, "Sensor reported a failure")}, nil
	}
	var out []signal.Signal
	if status == signal.SensorStatusNoWebCrypto {
		out = append(out, sig(IDNoWebCrypt, 1, 1, "Sensor ran without WebCrypto"))
	}
	sd := rc.Sensor
	var l3 *signal.SensorL3
	if sd != nil {
		l3 = sd.L3
	}
	if inc, ok := incomplete(sd, l3); ok {
		out = append(out, inc)
	}
	if l3 == nil {
		return out, nil
	}
	br := browserOf(rc)

	if l3.Webdriver != nil && *l3.Webdriver {
		s := sig(IDWebdriver, 1, 1, "navigator.webdriver is true")
		s.Veto = signal.VetoBot
		out = append(out, s)
	}
	if len(l3.AutoGlobals) > 0 {
		s := sig(IDGlobals, 0.6, 0.9, "Automation globals: "+joinN(l3.AutoGlobals, 3))
		if framework(l3.AutoGlobals) {
			s.Score, s.Confidence, s.Veto = 1, 1, signal.VetoBot
			s.Detail = "Automation-framework globals: " + joinN(l3.AutoGlobals, 3)
		}
		out = append(out, s)
	}
	// Firefox has no CDP, and its coarse timer clamp makes the console.debug cost ratio of the sensor probe noisy: a real default Firefox fired
	// this in 1 of 20 headed runs (T-064b), which sent that visitor to the interactive step. Playwright/Selenium Firefox is caught by webdriver.
	// The UA alone is not trusted: l3.auto.cdp is the only §18.3 escalation evidence, so a Chromium bot claiming Firefox must not drop it.
	// The exemption needs phase 1 to have matched the TLS stack to the claimed engine (l1.tls.browser_match; all 40 real Firefox runs of
	// T-064b had it, a Chromium stack under a Firefox UA gets l1.tls.ua_mismatch instead).
	if l3.CDP != nil && *l3.CDP && !(br.firefox && tlsMatchesClaim(rc)) {
		out = append(out, sig(IDCDP, 1, 0.7, "DevTools protocol side effect"))
	}
	if n := len(l3.NativeTamper); n > 0 {
		out = append(out, sig(IDTamper, min(1, float64(n)/3), 0.8, "Non-native functions: "+joinN(l3.NativeTamper, 3)))
	}
	if sc, why := headless(l3.Headless, br); sc > 0 {
		out = append(out, sig(IDHeadless, sc, 0.9, "Headless artefacts: "+why))
	}
	if f := l3.Iframe; f != nil && f.Match != nil && !*f.Match {
		out = append(out, sig(IDIframe, min(1, 0.4+0.2*float64(len(f.Diff))), 0.85, "Iframe differs from top frame: "+joinN(f.Diff, 3)))
	}
	if w := l3.Wasm; w != nil {
		switch {
		case w.FPDrift != nil && *w.FPDrift:
			out = append(out, sig(IDWasm, 1, 0.8, "WebAssembly fingerprint drift"))
		case w.OK != nil && !*w.OK:
			out = append(out, sig(IDWasm, 0.5, 0.7, "WebAssembly unavailable"))
		}
	}
	return out, nil
}

// tlsMatchesClaim reports whether phase 1 matched the TLS stack to the engine the User-Agent claims (l1.tls.browser_match, replayed in Prior).
func tlsMatchesClaim(rc *signal.RequestContext) bool {
	for _, p := range rc.Prior {
		if p.ID == l1tls.IDBrowserMatch && p.Score*p.Confidence > 0 {
			return true
		}
	}
	return false
}

func joinN(s []string, n int) string {
	if len(s) > n {
		s = s[:n]
	}
	return strings.Join(s, ",")
}

// framework reports whether any global is a framework-specific automation name.
func framework(globals []string) bool {
	for _, g := range globals {
		l := strings.ToLower(g)
		for _, p := range frameworkPrefixes {
			if strings.HasPrefix(l, p) {
				return true
			}
		}
	}
	return false
}

var frameworkPrefixes = []string{
	"cdc_", "$cdc_", "__playwright", "__pw", "playwright", "__nightmare", "callphantom", "_phantom", "phantom",
	"domautomation", "__selenium", "_selenium", "selenium", "__webdriver", "webdriver", "__driver", "_webdriver",
	"__fxdriver", "puppeteer", "__puppeteer", "$chrome_asyncscriptinfo", "__lastwatir", "calledselenium", "_driver",
	"cypress", "__cypress", "__nightwatch", "__protractor",
}

// probes counted by the completeness check, with the err-entry names that map to them.
var l3Probes = [...]string{"webdriver", "cdp", "headless", "iframe", "wasm", "webcrypto"}

// incomplete implements l3.sensor.incomplete for status "ok"/"no_webcrypto"/"":
// fires only when most (at least 4 of 6) L3 probes are missing, counting probes
// absent from the payload and probes listed in err as <probe>:skipped|timeout|error.
func incomplete(sd *signal.SensorData, l3 *signal.SensorL3) (signal.Signal, bool) {
	var present [len(l3Probes)]bool
	if l3 != nil {
		present = [...]bool{l3.Webdriver != nil, l3.CDP != nil, l3.Headless != nil, l3.Iframe != nil, l3.Wasm != nil, l3.WebCrypto != nil}
	}
	if sd != nil {
		for _, e := range sd.Err {
			name, kind, ok := strings.Cut(e, ":")
			if !ok || (kind != "skipped" && kind != "timeout" && kind != "error") {
				continue
			}
			for i, p := range l3Probes {
				if p == name {
					present[i] = false
				}
			}
		}
	}
	missing := 0
	for _, p := range present {
		if !p {
			missing++
		}
	}
	if missing < 4 {
		return signal.Signal{}, false
	}
	return sig(IDIncomplete, 0.5+0.25*float64(missing-4), 0.9, fmt.Sprintf("%d of %d browser probes missing", missing, len(l3Probes))), true
}
