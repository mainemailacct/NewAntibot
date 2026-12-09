// Package devtest provides the shared test fixtures of the sensor-phase L4/L5
// collectors: synthesised human visitors (the false-positive guardrail set),
// spoofing visitors, the real per-engine payloads captured by the T-021 sensor
// (testdata/) and a scorer that mimics the engine's layer capping (architecture
// 6.1). It is test support only; production code must not import it.
package devtest

import (
	"embed"
	"encoding/json"
	"math"
	"net/netip"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"antibot/decision/signal"
)

//go:embed testdata/*.json
var fixtureFS embed.FS

// Case is one visitor: a sensor-phase request context plus, for spoofers, the
// signal IDs that must fire.
type Case struct {
	Name string
	RC   *signal.RequestContext
	Want []string
}

// Now is the fixed ReceivedAt of every case (no DST transition anywhere near it).
var Now = time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)

// P returns a pointer to v.
func P[T any](v T) *T { return &v }

const (
	// ChromeWinUA is a Chrome 131 on Windows 10 User-Agent.
	ChromeWinUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	// IPhoneUA is an iOS 17.5 Safari User-Agent.
	IPhoneUA = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1"
	// SafariMacUA is a Safari 17 on macOS User-Agent.
	SafariMacUA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15"
	// FirefoxWinUA is a Firefox 128 on Windows User-Agent.
	FirefoxWinUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0"
)

// WinFonts, MacFonts, LinuxFonts and AndroidFonts are typical probe results.
var (
	WinFonts     = []string{"Segoe UI", "Calibri", "Cambria", "Consolas", "Tahoma", "Verdana", "Arial", "Times New Roman", "Segoe UI Emoji", "Lucida Console", "Helvetica"}
	MacFonts     = []string{"Helvetica Neue", "Helvetica", "Menlo", "Monaco", "Lucida Grande", "Avenir", "Optima", "Futura", "Apple Color Emoji", "Arial", "Verdana"}
	LinuxFonts   = []string{"DejaVu Sans", "DejaVu Sans Mono", "Liberation Sans", "Liberation Serif", "Ubuntu", "Cantarell", "Noto Sans", "Noto Color Emoji"}
	AndroidFonts = []string{"Roboto", "Noto Sans", "Noto Color Emoji", "Droid Sans", "Droid Serif"}
)

// Brand returns a UA-CH brands list with a GREASE entry.
func Brand(major string, names ...string) []signal.SensorBrand {
	out := make([]signal.SensorBrand, 0, len(names)+1)
	out = append(out, signal.SensorBrand{Brand: "Not_A Brand", Version: "24"})
	for _, n := range names {
		out = append(out, signal.SensorBrand{Brand: n, Version: major})
	}
	return out
}

// CHHeaders builds the three default Sec-CH-UA request headers.
func CHHeaders(brands []signal.SensorBrand, mobile bool, platform string) []signal.Header {
	var b strings.Builder
	for i, br := range brands {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(`"` + br.Brand + `";v="` + br.Version + `"`)
	}
	m := "?0"
	if mobile {
		m = "?1"
	}
	return []signal.Header{
		{Name: "sec-ch-ua", Value: b.String()},
		{Name: "sec-ch-ua-mobile", Value: m},
		{Name: "sec-ch-ua-platform", Value: `"` + platform + `"`},
	}
}

// New builds a sensor-phase request context for ua with the headers an honest
// browser sends: Accept-Language derived from langs, optional Client Hints.
func New(ua string, langs []string, ch []signal.Header) *signal.RequestContext {
	rc := &signal.RequestContext{
		RequestID: "r1", ReceivedAt: Now, Phase: signal.PhaseSensor,
		ClientIP: netip.MustParseAddr("203.0.113.7"), UserAgent: ua,
		Attrs:  map[string]string{signal.AttrSensorStatus: signal.SensorStatusOK, signal.AttrIPChanged: "0"},
		Enrich: signal.Enrichment{Country: "CH", Timezone: "Europe/Zurich"},
		Sensor: &signal.SensorData{V: 1, L4: &signal.SensorL4{}, L5: &signal.SensorL5{UA: ua, Langs: langs, TZ: "Europe/Zurich", TZOffset: P(-60)}},
	}
	if len(langs) > 0 {
		rc.Sensor.L5.Lang = langs[0]
		rc.Headers = append(rc.Headers, signal.Header{Name: "accept-language", Value: AcceptLanguage(langs)})
	}
	rc.Headers = append(rc.Headers, signal.Header{Name: "user-agent", Value: ua})
	rc.Headers = append(rc.Headers, ch...)
	return rc
}

// AcceptLanguage renders a browser-style Accept-Language header
// ("de-CH,fr-CH;q=0.9,en-US;q=0.8").
func AcceptLanguage(langs []string) string {
	var b strings.Builder
	for i, l := range langs {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(l)
		if i > 0 && i < 10 {
			b.WriteString(";q=0." + strconv.Itoa(10-i))
		}
	}
	return b.String()
}

// Points scores signals like the engine (architecture 6.1): weight*score*confidence,
// positives and negatives capped per layer (4.0 / 2.0), then Risk = 100/(1+e^-z), bias -3.
func Points(sigs []signal.Signal, defs ...[]signal.Def) (z float64) {
	w := map[string]float64{}
	for _, ds := range defs {
		for _, d := range ds {
			w[d.ID] = d.DefaultWeight
		}
	}
	pos, neg := map[signal.Layer]float64{}, map[signal.Layer]float64{}
	for _, s := range sigs {
		p := w[s.ID] * s.Score * s.Confidence
		if p >= 0 {
			pos[s.Layer] += p
		} else {
			neg[s.Layer] += p
		}
	}
	total := 0.0
	for _, v := range pos {
		total += math.Min(v, 4)
	}
	for _, v := range neg {
		total += math.Max(v, -2)
	}
	return total
}

// Risk converts summed points to the 0..100 risk with the default bias -3.
func Risk(points float64) float64 { return 100 / (1 + math.Exp(-(-3 + points))) }

// Balanced thresholds (architecture 6.2).
const (
	BalancedChallenge = 45.0
	BalancedBot       = 80.0
)

// IDs returns the sorted signal IDs.
func IDs(sigs []signal.Signal) []string {
	out := make([]string, 0, len(sigs))
	for _, s := range sigs {
		out = append(out, s.ID)
	}
	sort.Strings(out)
	return out
}

// Fixtures returns the real payloads captured by the T-021 sensor in Chromium,
// Firefox and WebKit (headless and headed, 250 ms flow and the full collection).
// The "device" is the automated Windows machine: Africa/Lagos, 203.0.113.9.
func Fixtures() []Case {
	ents, err := fixtureFS.ReadDir("testdata")
	if err != nil {
		panic(err)
	}
	var out []Case
	for _, e := range ents {
		b, err := fixtureFS.ReadFile(path.Join("testdata", e.Name()))
		if err != nil {
			panic(err)
		}
		var sd signal.SensorData
		if err := json.Unmarshal(b, &sd); err != nil {
			panic(err)
		}
		name := strings.TrimSuffix(e.Name(), ".json")
		ua := engineUA(name)
		var ch []signal.Header
		langs := []string{"en-US", "en"}
		if sd.L5 != nil {
			if sd.L5.UA != "" {
				ua = sd.L5.UA
			}
			if sd.L5.UAData != nil {
				ch = CHHeaders(sd.L5.UAData.Brands, sd.L5.UAData.Mobile != nil && *sd.L5.UAData.Mobile, sd.L5.UAData.Platform)
			}
		}
		rc := New(ua, langs, ch)
		rc.Sensor = &sd
		rc.ClientIP = netip.MustParseAddr("203.0.113.9")
		rc.Enrich = signal.Enrichment{Country: "NG", Timezone: "Africa/Lagos"}
		out = append(out, Case{Name: name, RC: rc})
	}
	return out
}

func engineUA(name string) string {
	switch {
	case strings.HasPrefix(name, "firefox"):
		return "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:159.0) Gecko/20100101 Firefox/159.0"
	case strings.HasPrefix(name, "webkit"):
		return "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.2 Safari/605.1.15"
	case strings.Contains(name, "headless"):
		return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/159.0.8154.6 Safari/537.36"
	}
	return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
}
