package l3browser

import (
	"context"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"antibot/decision/engine"
	"antibot/decision/signal"
	"antibot/decision/signals/l1tls"
)

type fixture struct {
	UA      string             `json:"ua"`
	Browser string             `json:"browser"`
	OS      string             `json:"os"`
	Type    string             `json:"type"`
	InApp   string             `json:"inApp"`
	Expect  string             `json:"expect"`
	Payload *signal.SensorData `json:"payload"`
}

func load(t *testing.T, path string) map[string]fixture {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]fixture{}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func (f fixture) rc(attrs map[string]string) *signal.RequestContext {
	if attrs == nil {
		attrs = map[string]string{"sensor_status": "ok"}
	}
	return &signal.RequestContext{
		Phase: signal.PhaseSensor, UserAgent: f.UA, Sensor: f.Payload, Attrs: attrs,
		Enrich: signal.Enrichment{Device: signal.DeviceInfo{Browser: f.Browser, OS: f.OS, Type: f.Type, InApp: f.InApp}},
	}
}

func collect(t *testing.T, rc *signal.RequestContext) map[string]signal.Signal {
	t.Helper()
	s, err := New().Collect(context.Background(), rc)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]signal.Signal{}
	for _, x := range s {
		m[x.ID] = x
	}
	return m
}

func decide(t *testing.T, rc *signal.RequestContext) engine.Decision {
	t.Helper()
	e, err := engine.New(engine.Config{}, nil, New())
	if err != nil {
		t.Fatal(err)
	}
	return e.Decide(context.Background(), rc, engine.Policy{Mode: engine.ModeBalanced})
}

// guardrail: no single signal alone reaches the balanced Bot threshold (risk 80),
// and the combined L3 points stay below the balanced Challenge threshold (risk 45).
func guardrail(t *testing.T, name string, rc *signal.RequestContext) {
	t.Helper()
	d := decide(t, rc)
	if d.Action != engine.ActionAllow || d.VetoedBy != "" || d.Risk >= 45 {
		t.Errorf("%s: action %s risk %.1f veto %q contribs %+v", name, d.Action, d.Risk, d.VetoedBy, d.Contributions)
	}
	for _, c := range d.Contributions {
		if r := 100 / (1 + math.Exp(3-c.Points)); r >= 80 {
			t.Errorf("%s: %s alone crosses Bot threshold (%.1f)", name, c.SignalID, r)
		}
	}
}

func TestFPGuardrailHumans(t *testing.T) {
	m := load(t, "testdata/humans.json")
	if len(m) < 15 {
		t.Fatalf("only %d human fixtures", len(m))
	}
	for name, f := range m {
		t.Run(name, func(t *testing.T) { guardrail(t, name, f.rc(nil)) })
	}
}

func TestHumanBrowserAwareNoHeadlessArtifacts(t *testing.T) {
	// Safari/iOS/Firefox have no window.chrome, mobile has zero plugins, WebViews
	// differ: none of these may fire l3.headless.artifacts.
	for name, f := range load(t, "testdata/humans.json") {
		if name == "chrome-pdf-viewer-off" || name == "privacy-extension" {
			continue
		}
		if _, hit := collect(t, f.rc(nil))[IDHeadless]; hit {
			t.Errorf("%s fired %s", name, IDHeadless)
		}
	}
}

func TestAutomationFixtures(t *testing.T) {
	want := map[string]string{
		"veto": IDWebdriver + "|" + IDGlobals, "cdp": IDCDP, "headless": IDHeadless, "iframe": IDIframe, "wasm": IDWasm, "tamper": IDTamper,
	}
	for name, f := range load(t, "testdata/automation.json") {
		t.Run(name, func(t *testing.T) {
			got := collect(t, f.rc(nil))
			ok := false
			for _, id := range strings.Split(want[f.Expect], "|") {
				if _, hit := got[id]; hit {
					ok = true
				}
			}
			if !ok {
				t.Fatalf("expected %s, got %v", want[f.Expect], keys(got))
			}
			d := decide(t, f.rc(nil))
			if f.Expect == "veto" && (d.Action != engine.ActionDeceive || d.VetoedBy == "") {
				t.Fatalf("expected veto, got %+v", d)
			}
			if f.Expect != "veto" && d.VetoedBy != "" {
				t.Fatalf("unexpected veto %s", d.VetoedBy)
			}
		})
	}
}

func keys(m map[string]signal.Signal) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}

// Real payloads captured by the sensor (T-021) under Playwright: all four engines
// report webdriver=true -> VetoBot; no probe may panic or be misread.
func TestCapturedPlaywrightFixtures(t *testing.T) {
	files, _ := filepath.Glob("../../../sensor/test/fixtures/*.json")
	if len(files) < 8 {
		t.Fatalf("captured fixtures missing: %v", files)
	}
	for _, path := range files {
		name := filepath.Base(path)
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var sd signal.SensorData
		if err := json.Unmarshal(b, &sd); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		rc := &signal.RequestContext{Phase: signal.PhaseSensor, Sensor: &sd, Attrs: map[string]string{"sensor_status": "ok"}}
		if sd.L5 != nil {
			rc.UserAgent = sd.L5.UA
		}
		got := collect(t, rc)
		wd, ok := got[IDWebdriver]
		if !ok || wd.Veto != signal.VetoBot {
			t.Errorf("%s: webdriver not vetoed: %v", name, keys(got))
		}
		if d := decide(t, rc); d.Action != engine.ActionDeceive || d.VetoedBy != IDWebdriver {
			t.Errorf("%s: %+v", name, d.Action)
		}
		// cdp: true in Chromium and WebKit, false in Firefox.
		_, cdp := got[IDCDP]
		if strings.HasPrefix(name, "firefox") == cdp {
			t.Errorf("%s: cdp=%v", name, cdp)
		}
		_, hl := got[IDHeadless]
		if strings.HasPrefix(name, "chromium-headless") != hl {
			t.Errorf("%s: headless artifacts=%v", name, hl)
		}
		// Playwright WebKit: iframe screen mismatch.
		if _, ifr := got[IDIframe]; strings.HasPrefix(name, "webkit") && !ifr && sd.L3 != nil && sd.L3.Iframe != nil {
			t.Errorf("%s: iframe mismatch not caught", name)
		}
		// Slow device skipped probes must not, on their own, fire incomplete.
		if _, inc := got[IDIncomplete]; inc {
			t.Errorf("%s: incomplete fired", name)
		}
		// Without the webdriver flag the captured browsers are not vetoed.
		wdf := false
		sd.L3.Webdriver = &wdf
		if d := decide(t, rc); d.VetoedBy != "" {
			t.Errorf("%s: vetoed without webdriver: %s", name, d.VetoedBy)
		}
	}
}

func TestSensorStatus(t *testing.T) {
	rc := func(st string, sd *signal.SensorData) *signal.RequestContext {
		return &signal.RequestContext{Phase: signal.PhaseSensor, Sensor: sd, Attrs: map[string]string{"sensor_status": st}}
	}
	if s := collect(t, rc("invalid", nil)); len(s) != 1 || s[IDInvalid].Veto != signal.VetoBot {
		t.Fatalf("invalid: %v", s)
	}
	if s := collect(t, rc("nojs", nil)); len(s) != 1 || s[IDNoJS].Veto != signal.VetoNone {
		t.Fatalf("nojs: %v", s)
	}
	if s := collect(t, rc("error", nil)); len(s) != 1 || s[IDIncomplete].Score != 1 {
		t.Fatalf("error: %v", s)
	}
	if s := collect(t, rc("no_webcrypto", &signal.SensorData{L3: &signal.SensorL3{}})); s[IDNoWebCrypt].ID == "" {
		t.Fatalf("no_webcrypto: %v", s)
	}
	for _, st := range []string{"nojs", "error"} {
		if d := decide(t, rc(st, nil)); d.Action != engine.ActionAllow || d.Risk >= 45 {
			t.Errorf("%s alone: %+v", st, d.Action)
		}
	}
	if collect(t, nil) != nil && len(collect(t, nil)) != 0 {
		t.Fatal("nil rc")
	}
	// ok status but nil sensor -> everything missing.
	if s := collect(t, rc("ok", nil)); s[IDIncomplete].Score != 1 {
		t.Fatalf("empty: %v", s)
	}
}

func b(v bool) *bool { return &v }

func TestIncompleteSkippedProbes(t *testing.T) {
	full := func() *signal.SensorData {
		return &signal.SensorData{L3: &signal.SensorL3{Webdriver: b(false), CDP: b(false), Headless: &signal.SensorHeadless{},
			Iframe: &signal.SensorIframe{Match: b(true)}, Wasm: &signal.SensorWasm{OK: b(true)}, WebCrypto: b(true)}}
	}
	rc := func(sd *signal.SensorData) *signal.RequestContext {
		return &signal.RequestContext{Sensor: sd, Attrs: map[string]string{"sensor_status": "ok"}}
	}
	sd := full()
	if _, hit := collect(t, rc(sd))[IDIncomplete]; hit {
		t.Fatal("complete payload fired")
	}
	// A few skipped/timed-out probes on a slow device: neutral.
	sd.Err = []string{"iframe:skipped", "wasm:timeout", "fonts:skipped", "webgl:skipped", "hw:timeout", "garbage"}
	if _, hit := collect(t, rc(sd))[IDIncomplete]; hit {
		t.Fatal("2 missing probes fired")
	}
	// Most probes missing: fires, scaling with the number missing.
	sd = full()
	sd.Err = []string{"iframe:skipped", "wasm:skipped", "headless:timeout", "cdp:error"}
	s := collect(t, rc(sd))[IDIncomplete]
	if s.ID == "" || s.Score != 0.5 {
		t.Fatalf("4 missing: %+v", s)
	}
	sd.L3.Webdriver = nil
	if s := collect(t, rc(sd))[IDIncomplete]; s.Score != 0.75 {
		t.Fatalf("5 missing: %+v", s)
	}
	// Empty L3 object, and sensor without L3.
	if s := collect(t, rc(&signal.SensorData{L3: &signal.SensorL3{}}))[IDIncomplete]; s.Score != 1 {
		t.Fatalf("empty L3: %+v", s)
	}
	if s := collect(t, rc(&signal.SensorData{V: 1}))[IDIncomplete]; s.Score != 1 {
		t.Fatalf("no L3: %+v", s)
	}
}

func TestGlobalsGenericVsFramework(t *testing.T) {
	mk := func(g ...string) *signal.RequestContext {
		return &signal.RequestContext{Sensor: &signal.SensorData{L3: &signal.SensorL3{AutoGlobals: g, Webdriver: b(false), CDP: b(false), Headless: &signal.SensorHeadless{}, Iframe: &signal.SensorIframe{}, Wasm: &signal.SensorWasm{}}}}
	}
	if s := collect(t, mk("someWeirdThing"))[IDGlobals]; s.Veto != signal.VetoNone || s.Score != 0.6 {
		t.Fatalf("generic: %+v", s)
	}
	for _, g := range []string{"cdc_x", "$cdc_asdj", "__playwright__binding__", "__pwInitScripts", "callPhantom", "_phantom", "domAutomationController",
		"__nightmare", "__selenium_unwrapped", "__webdriver_script_fn", "__fxdriver_x", "Cypress", "__nightwatch", "puppeteer_x"} {
		if s := collect(t, mk(g))[IDGlobals]; s.Veto != signal.VetoBot {
			t.Errorf("%s not framework-specific", g)
		}
	}
	if s := collect(t, mk("a", "someWeirdThing", "cdc_q", "d"))[IDGlobals]; s.Veto != signal.VetoBot || !strings.Contains(s.Detail, "a,someWeirdThing,cdc_q") {
		t.Fatalf("%+v", s)
	}
}

func TestUASniffFallback(t *testing.T) {
	cases := map[string]browserInfo{
		"Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36":                        {chromium: true, desktop: true},
		"Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36 Edg/131.0":              {chromium: true, desktop: true},
		"Mozilla/5.0 (Linux; Android 13; wv) AppleWebKit/537.36 Chrome/131 Mobile Safari/537.36":                 {webview: true, mobile: true},
		"Mozilla/5.0 (iPhone; CPU iPhone OS 17_5) AppleWebKit/605 Mobile/15E148 FBAN/FBIOS":                      {webview: true, mobile: true},
		"Mozilla/5.0 (iPhone; CPU iPhone OS 17_5) AppleWebKit/605 CriOS/131 Mobile/15E148 Safari/604.1":          {mobile: true},
		"Mozilla/5.0 (Windows NT 10.0; rv:132.0) Gecko/20100101 Firefox/132.0":                                   {desktop: true, firefox: true},
		"Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 SamsungBrowser/25.0 Chrome/121 Mobile Safari/537.36": {mobile: true},
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Version/17 Safari/605.1.15":        {desktop: true},
		"curl/8": {},
	}
	for ua, want := range cases {
		if got := browserOf(&signal.RequestContext{UserAgent: ua}); got != want {
			t.Errorf("%s: %+v want %+v", ua, got, want)
		}
	}
	// UA from the sensor payload when the request UA is empty.
	got := browserOf(&signal.RequestContext{Sensor: &signal.SensorData{L5: &signal.SensorL5{UA: "Mozilla/5.0 (Windows NT 10.0) Chrome/131 Safari/537"}}})
	if !got.chromium {
		t.Fatal("sensor UA fallback")
	}
}

func TestHeadlessRulesAndMeta(t *testing.T) {
	if s, _ := headless(nil, browserInfo{chromium: true}); s != 0 {
		t.Fatal("nil")
	}
	h := &signal.SensorHeadless{ChromeObj: b(false)}
	if s, _ := headless(h, browserInfo{webview: true, chromium: true}); s != 0 {
		t.Fatal("webview")
	}
	if s, _ := headless(h, browserInfo{}); s != 0 {
		t.Fatal("non chromium")
	}
	// T-027b: one artefact alone (a cold-start transient on a normal browser) never scores; two independent ones do.
	for name, one := range map[string]*signal.SensorHeadless{
		"chromeObj": {ChromeObj: b(false)}, "outerZero": {OuterZero: b(true)}, "perm": {PermNotif: "denied", PermQuery: "prompt"},
		"plugins": {Plugins: new(int), MimeTypes: new(int)},
	} {
		if s, _ := headless(one, browserInfo{chromium: true, desktop: true}); s != 0 {
			t.Fatalf("%s alone must not score: %v", name, s)
		}
	}
	if s, _ := headless(&signal.SensorHeadless{ChromeObj: b(false), OuterZero: b(true)}, browserInfo{chromium: true, desktop: true}); s != 0.9 {
		t.Fatalf("two artefacts %v", s)
	}
	all := &signal.SensorHeadless{ChromeObj: b(false), Plugins: new(int), MimeTypes: new(int), PermNotif: "denied", PermQuery: "prompt", OuterZero: b(true)}
	if s, why := headless(all, browserInfo{chromium: true, desktop: true}); s != 1 || !strings.Contains(why, "plugins") {
		t.Fatalf("%v %s", s, why)
	}
	if s, _ := headless(&signal.SensorHeadless{OuterZero: b(true)}, browserInfo{chromium: true, mobile: true}); s != 0 {
		t.Fatal("mobile outer zero")
	}
	c := New()
	if c.Name() != "l3browser" || c.Layer() != signal.LayerBrowser || len(c.Defs()) != 11 || len(Defs()) != 11 ||
		!signal.RunsIn(c, signal.PhaseSensor) || signal.RunsIn(c, signal.PhaseRequest) {
		t.Fatal("meta")
	}
	// iframe / wasm weak paths
	if s := collect(t, &signal.RequestContext{Sensor: &signal.SensorData{L3: &signal.SensorL3{Wasm: &signal.SensorWasm{OK: b(false)}, Iframe: &signal.SensorIframe{Match: b(false)}}}}); s[IDWasm].Score != 0.5 || s[IDIframe].Score != 0.4 {
		t.Fatalf("%+v", s)
	}
}

// T-064b: the console-timing CDP probe is meaningless in Firefox (coarse timer): a Firefox whose TLS stack phase 1 matched to Firefox never
// gets l3.auto.cdp. A Firefox UA alone does not exempt (a Chromium bot could claim Firefox); Chromium keeps the signal either way.
func TestCDPIgnoredForTLSConfirmedFirefox(t *testing.T) {
	const ff = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:161.0) Gecko/20100101 Firefox/161.0"
	const chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36"
	match := []signal.Signal{{ID: l1tls.IDBrowserMatch, Score: 1, Confidence: 0.9}}
	mismatch := []signal.Signal{{ID: l1tls.IDUAMismatch, Score: 0.8, Confidence: 0.6}}
	mk := func(ua string, prior []signal.Signal) *signal.RequestContext {
		return &signal.RequestContext{UserAgent: ua, Prior: prior, Sensor: &signal.SensorData{L3: &signal.SensorL3{Webdriver: b(false), CDP: b(true), Headless: &signal.SensorHeadless{},
			Iframe: &signal.SensorIframe{Match: b(true)}, Wasm: &signal.SensorWasm{OK: b(true)}, WebCrypto: b(true)}}, Attrs: map[string]string{"sensor_status": "ok"}}
	}
	for _, tc := range []struct {
		name  string
		ua    string
		prior []signal.Signal
		want  bool
	}{
		{"Firefox UA, TLS matched to Firefox", ff, match, false},
		{"Firefox UA over a Chromium TLS stack (spoofed UA)", ff, mismatch, true},
		{"Firefox UA without TLS evidence", ff, nil, true},
		{"Chrome UA", chrome, match, true},
	} {
		if _, hit := collect(t, mk(tc.ua, tc.prior))[IDCDP]; hit != tc.want {
			t.Errorf("%s: l3.auto.cdp fired=%v, want %v", tc.name, hit, tc.want)
		}
	}
}
