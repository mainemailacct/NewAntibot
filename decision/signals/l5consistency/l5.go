// Package l5consistency emits the sensor-phase L5 consistency signals: the
// browser's own view (timezone, languages, User-Agent, platform, RTT) is
// compared with what the edge saw on the wire and with IP geolocation
// (architecture 15.3, 15.9). Missing probes and attrs are neutral. See README.md
// for every rule, weight and the false-positive reasoning.
package l5consistency

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"time"
	_ "time/tzdata" // IANA zones must resolve on hosts without a system zoneinfo (Windows, scratch images)

	"antibot/decision/fingerprint/tlsfp"
	"antibot/decision/signal"
	"antibot/decision/signals/l4device/claim"
)

// Signal IDs.
const (
	IDTZGeo      = "l5.tz.geo_mismatch"
	IDLangHeader = "l5.lang.header_mismatch"
	IDLangGeo    = "l5.lang.geo_mismatch"
	IDUAJS       = "l5.ua.js_mismatch"
	IDPlatform   = "l5.platform.impossible"
	IDTLSSensor  = "l5.tls.sensor_mismatch"
	IDIPChanged  = "l5.ip.changed"
	IDRTTProxy   = "l5.rtt.proxy_chain"
)

var defs = []signal.Def{
	{ID: IDTZGeo, Layer: signal.LayerConsistency, DefaultWeight: 1.0, Category: signal.CatProxy, Description: "Browser timezone offset differs from the IP geolocation timezone by more than one hour"},
	{ID: IDLangHeader, Layer: signal.LayerConsistency, DefaultWeight: 1.5, Category: signal.CatUnknownBot, Description: "Accept-Language header disagrees with navigator.languages"},
	{ID: IDLangGeo, Layer: signal.LayerConsistency, DefaultWeight: 0.5, Category: signal.CatNone, Description: "No browser language is spoken in the IP geolocation country (weak)"},
	{ID: IDUAJS, Layer: signal.LayerConsistency, DefaultWeight: 2.5, Category: signal.CatUnknownBot, Description: "navigator.userAgent / userAgentData disagree with the HTTP User-Agent / Client Hints"},
	{ID: IDPlatform, Layer: signal.LayerConsistency, DefaultWeight: 3.0, Category: signal.CatUnknownBot, Description: "Impossible OS / browser / GPU / hardware combination"},
	{ID: IDTLSSensor, Layer: signal.LayerConsistency, DefaultWeight: 2.5, Category: signal.CatUnknownBot, Description: "TLS stack of the sensor POST differs from the TLS stack of the page request"},
	{ID: IDIPChanged, Layer: signal.LayerConsistency, DefaultWeight: 0.4, Category: signal.CatNone, Description: "Client IP changed between the page request and the sensor POST"},
	{ID: IDRTTProxy, Layer: signal.LayerConsistency, DefaultWeight: 1.5, Category: signal.CatProxy, Description: "HTTP round trips are far slower than the TCP RTT (proxy chain)"},
}

// Defs returns the signal Defs of the L5 collector (catalogue generator).
func Defs() []signal.Def { return append([]signal.Def(nil), defs...) }

type collector struct {
	ja4 map[string]tlsfp.Family
	db  *tlsfp.ProfileDB
}

// New returns the sensor-phase L5 consistency collector. A nil profiles uses
// the embedded TLS profiles (used for l5.tls.sensor_mismatch).
func New(profiles *tlsfp.ProfileDB) signal.Collector {
	if profiles == nil {
		profiles = tlsfp.NewProfileDB()
	}
	c := &collector{db: profiles, ja4: map[string]tlsfp.Family{}}
	for _, p := range profiles.Profiles() {
		for _, j := range p.JA4 {
			c.ja4[j] = p.Family
		}
	}
	return c
}

func (*collector) Name() string { return "l5consistency" }

// Inline marks the collector as CPU-only: the engine runs it without a timeout (T-027b).
func (*collector) Inline() bool           { return true }
func (*collector) Layer() signal.Layer    { return signal.LayerConsistency }
func (*collector) Defs() []signal.Def     { return Defs() }
func (*collector) Phases() []signal.Phase { return []signal.Phase{signal.PhaseSensor} }

// view is the single-pass extraction of the request headers used by the rules.
type view struct {
	ua, acceptLang, chUA, chMobile, chPlatform string
}

func scan(rc *signal.RequestContext) view {
	v := view{ua: rc.UserAgent}
	for _, h := range rc.Headers {
		switch len(h.Name) {
		case 10:
			if v.ua == "" && strings.EqualFold(h.Name, "user-agent") {
				v.ua = h.Value
			}
		case 15:
			if strings.EqualFold(h.Name, "accept-language") {
				v.acceptLang = h.Value
			}
		case 9:
			if strings.EqualFold(h.Name, "sec-ch-ua") {
				v.chUA = h.Value
			}
		case 16:
			if strings.EqualFold(h.Name, "sec-ch-ua-mobile") {
				v.chMobile = h.Value
			}
		case 18:
			if strings.EqualFold(h.Name, "sec-ch-ua-platform") {
				v.chPlatform = strings.Trim(h.Value, `" `)
			}
		}
	}
	return v
}

// Collect implements signal.Collector.
func (c *collector) Collect(ctx context.Context, rc *signal.RequestContext) ([]signal.Signal, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if rc == nil || rc.Attrs[signal.AttrSensorStatus] == signal.SensorStatusInvalid {
		return nil, nil
	}
	var out []signal.Signal
	if rc.Attrs[signal.AttrIPChanged] == "1" {
		out = append(out, signal.Signal{ID: IDIPChanged, Layer: signal.LayerConsistency, Score: 1, Confidence: 0.7,
			Detail: "client IP changed between page request and sensor POST"})
	}
	if s, ok := c.tlsMismatch(rc); ok {
		out = append(out, s)
	}
	if rc.Sensor == nil || rc.Sensor.L5 == nil && rc.Sensor.L4 == nil {
		return out, nil
	}
	v := scan(rc)
	l5 := rc.Sensor.L5
	if l5 != nil {
		if s, ok := tzGeo(rc, l5); ok {
			out = append(out, s)
		}
		if s, ok := langHeader(&v, l5); ok {
			out = append(out, s)
		}
		if s, ok := langGeo(rc, l5); ok {
			out = append(out, s)
		}
		if s, ok := uaJS(&v, l5); ok {
			out = append(out, s)
		}
		if s, ok := rttProxy(rc, l5); ok {
			out = append(out, s)
		}
	}
	if s, ok := platformImpossible(rc, &v); ok {
		out = append(out, s)
	}
	return out, nil
}

// ---- l5.tz.geo_mismatch ----

var tzCache sync.Map // IANA name -> *time.Location (nil when unknown)

func location(name string) *time.Location {
	if name == "" {
		return nil
	}
	if v, ok := tzCache.Load(name); ok {
		return v.(*time.Location)
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		loc = nil
	}
	tzCache.Store(name, loc)
	return loc
}

func offsetMin(loc *time.Location, at time.Time) int {
	_, off := at.In(loc).Zone()
	return off / 60
}

// tzGeo compares the browser's current UTC offset with the IP geolocation
// timezone's offset at request time. Up to one hour of difference (neighbouring
// zones, DST transitions, imprecise geo) is tolerated; the score grows with the gap.
func tzGeo(rc *signal.RequestContext, l5 *signal.SensorL5) (signal.Signal, bool) {
	if rc.Enrich.IsPrivate {
		return signal.Signal{}, false
	}
	geo := location(rc.Enrich.Timezone)
	if geo == nil {
		return signal.Signal{}, false
	}
	at := rc.ReceivedAt
	if at.IsZero() {
		at = time.Now()
	}
	var sensor int
	switch {
	case l5.TZOffset != nil && *l5.TZOffset >= -14*60 && *l5.TZOffset <= 14*60:
		sensor = -*l5.TZOffset // getTimezoneOffset is minutes *west* of UTC
	case location(l5.TZ) != nil:
		sensor = offsetMin(location(l5.TZ), at)
	default:
		return signal.Signal{}, false
	}
	diff := sensor - offsetMin(geo, at)
	if diff < 0 {
		diff = -diff
	}
	var score float64
	switch {
	case diff <= 60:
		return signal.Signal{}, false
	case diff <= 120:
		score = 0.35
	case diff <= 240:
		score = 0.6
	default:
		score = 0.85
	}
	return signal.Signal{ID: IDTZGeo, Layer: signal.LayerConsistency, Score: score, Confidence: 0.8,
		Detail:   "browser timezone offset differs from the IP geolocation by " + strconv.Itoa(diff/60) + " h",
		Evidence: map[string]string{"diffMin": strconv.Itoa(diff)}}, true
}

// ---- languages ----

// primary returns the lower-case primary language subtag of a BCP-47 tag
// ("zh-Hans-CN" -> "zh", "en_US" -> "en") and the region subtag ("US") or "".
func primary(tag string) (lang, region string) {
	tag = strings.TrimSpace(tag)
	end := len(tag)
	for i := 0; i < len(tag); i++ {
		if tag[i] == '-' || tag[i] == '_' {
			end = i
			break
		}
	}
	lang = strings.ToLower(tag[:end])
	switch lang {
	case "iw":
		lang = "he"
	case "in":
		lang = "id"
	case "no":
		lang = "nb"
	}
	rest := tag[end:]
	for len(rest) > 1 {
		rest = rest[1:]
		part := rest
		if i := strings.IndexAny(rest, "-_"); i >= 0 {
			part, rest = rest[:i], rest[i:]
		} else {
			rest = ""
		}
		if len(part) == 2 {
			return lang, strings.ToUpper(part)
		}
	}
	return lang, ""
}

// headerTags splits an Accept-Language value into its tags in wire order (q-values dropped).
func headerTags(h string, yield func(tag string) bool) {
	for len(h) > 0 {
		var t string
		t, h, _ = strings.Cut(h, ",")
		if i := strings.IndexByte(t, ';'); i >= 0 {
			t = t[:i]
		}
		t = strings.TrimSpace(t)
		if t != "" && t != "*" && !yield(t) {
			return
		}
	}
}

func jsLang(l5 *signal.SensorL5) string {
	if len(l5.Langs) > 0 && l5.Langs[0] != "" {
		return l5.Langs[0]
	}
	return l5.Lang
}

// langHeader: browsers derive Accept-Language from navigator.languages, so the
// first tags must agree. A different primary language that does not appear
// anywhere in the header is header spoofing (0.9); a reordering (0.4) or a
// region-only difference such as en-US vs en-GB (0.3) is weak.
func langHeader(v *view, l5 *signal.SensorL5) (signal.Signal, bool) {
	js := jsLang(l5)
	if js == "" || v.acceptLang == "" {
		return signal.Signal{}, false
	}
	jl, jr := primary(js)
	var first string
	inList := false
	headerTags(v.acceptLang, func(tag string) bool {
		if first == "" {
			first = tag
		}
		if l, _ := primary(tag); l == jl {
			inList = true
		}
		return true
	})
	if first == "" {
		return signal.Signal{}, false
	}
	hl, hr := primary(first)
	var score float64
	switch {
	case hl == jl:
		if jr != "" && hr != "" && jr != hr {
			score = 0.3
		}
	case inList:
		score = 0.4
	default:
		score = 0.9
	}
	if score == 0 {
		return signal.Signal{}, false
	}
	return signal.Signal{ID: IDLangHeader, Layer: signal.LayerConsistency, Score: score, Confidence: 0.85,
		Detail: "Accept-Language disagrees with navigator.languages", Evidence: map[string]string{"header": hl, "js": jl}}, true
}

// langGeo: weak. None of the browser's languages is spoken in the IP country
// (English-only lists score lower: English is the common second language).
func langGeo(rc *signal.RequestContext, l5 *signal.SensorL5) (signal.Signal, bool) {
	if rc.Enrich.Country == "" || rc.Enrich.IsPrivate {
		return signal.Signal{}, false
	}
	langs := l5.Langs
	if len(langs) == 0 {
		if l5.Lang == "" {
			return signal.Signal{}, false
		}
		langs = []string{l5.Lang}
	}
	englishOnly := true
	for _, t := range langs {
		l, _ := primary(t)
		has, ok := countryHasLang(rc.Enrich.Country, l)
		if !ok {
			return signal.Signal{}, false
		}
		if has {
			return signal.Signal{}, false
		}
		if l != "en" {
			englishOnly = false
		}
	}
	score := 0.6
	if englishOnly {
		score = 0.3
	}
	return signal.Signal{ID: IDLangGeo, Layer: signal.LayerConsistency, Score: score, Confidence: 0.6,
		Detail: "no browser language is spoken in the IP country", Evidence: map[string]string{"country": rc.Enrich.Country}}, true
}

// ---- l5.ua.js_mismatch ----

func osFromPlatformName(p string) string {
	switch p {
	case "Windows":
		return claim.Windows
	case "macOS":
		return claim.MacOS
	case "Linux":
		return claim.Linux
	case "Android":
		return claim.Android
	case "Chrome OS", "ChromeOS":
		return claim.ChromeOS
	case "iOS":
		return claim.IOS
	}
	return ""
}

// osCompatible: Android and ChromeOS are Linux kernels; Chrome "desktop site"
// mode on Android reports a Linux UA over an Android platform.
func osCompatible(a, b string) bool {
	if a == b {
		return true
	}
	lin := func(s string) bool { return s == claim.Linux || s == claim.Android || s == claim.ChromeOS }
	return lin(a) && lin(b)
}

func isGrease(name string) bool {
	return strings.HasPrefix(name, "Not") && strings.HasSuffix(name, "Brand")
}

// hasQuoted reports whether header contains `"name"`.
func hasQuoted(header, name string) bool {
	for i := 0; ; {
		j := strings.Index(header[i:], name)
		if j < 0 {
			return false
		}
		j += i
		if j > 0 && header[j-1] == '"' && j+len(name) < len(header) && header[j+len(name)] == '"' {
			return true
		}
		i = j + 1
	}
}

func uaJS(v *view, l5 *signal.SensorL5) (signal.Signal, bool) {
	var best float64
	var names [4]string
	n := 0
	hit := func(name string, score float64) {
		if n < len(names) {
			names[n] = name
		}
		n++
		if score > best {
			best = score
		}
	}
	if v.ua != "" && l5.UA != "" && strings.TrimSpace(v.ua) != strings.TrimSpace(l5.UA) {
		a, b := claim.Parse(v.ua), claim.Parse(l5.UA)
		if a.OS != b.OS || a.Engine != b.Engine || a.Phone != b.Phone {
			hit("http_vs_js_ua", 1)
		} else {
			hit("http_vs_js_ua_minor", 0.5)
		}
	}
	if d := l5.UAData; d != nil {
		jc := claim.Parse(l5.UA)
		if os := osFromPlatformName(d.Platform); os != "" && jc.OS != "" && !osCompatible(os, jc.OS) {
			hit("uadata_platform_vs_ua", 0.9)
		}
		if d.Mobile != nil {
			if jc.Phone && !*d.Mobile || *d.Mobile && (jc.OS == claim.Windows || jc.OS == claim.MacOS) {
				hit("uadata_mobile_vs_ua", 0.9)
			}
		}
		if v.chPlatform != "" {
			if os, hos := osFromPlatformName(d.Platform), osFromPlatformName(v.chPlatform); os != "" && hos != "" && !osCompatible(os, hos) {
				hit("uadata_platform_vs_ch", 0.9)
			}
		}
		if v.chMobile != "" && d.Mobile != nil && (v.chMobile == "?1") != *d.Mobile {
			hit("uadata_mobile_vs_ch", 0.9)
		}
		if v.chUA != "" && len(d.Brands) > 0 {
			real, overlap := 0, false
			for _, b := range d.Brands {
				if isGrease(b.Brand) {
					continue
				}
				real++
				if hasQuoted(v.chUA, b.Brand) {
					overlap = true
				}
			}
			if real > 0 && !overlap {
				hit("uadata_brands_vs_ch", 0.8)
			}
		}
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
	return signal.Signal{ID: IDUAJS, Layer: signal.LayerConsistency, Score: score, Confidence: 0.9,
		Detail: "JavaScript User-Agent view disagrees with the request headers", Evidence: map[string]string{"rules": strings.Join(names[:k], ",")}}, true
}

// ---- l5.platform.impossible ----

// platformOS maps navigator.platform to an OS claim; "" = unknown string (neutral).
func platformOS(p string) string {
	switch {
	case strings.HasPrefix(p, "Win"):
		return claim.Windows
	case strings.HasPrefix(p, "Mac"):
		return claim.MacOS
	case strings.HasPrefix(p, "iPhone"), strings.HasPrefix(p, "iPad"), strings.HasPrefix(p, "iPod"):
		return claim.IOS
	case strings.HasPrefix(p, "Linux"), strings.HasPrefix(p, "X11"):
		return claim.Linux
	case strings.HasPrefix(p, "CrOS"):
		return claim.ChromeOS
	}
	return ""
}

func platformImpossible(rc *signal.RequestContext, v *view) (signal.Signal, bool) {
	ua := v.ua
	if ua == "" && rc.Sensor.L5 != nil {
		ua = rc.Sensor.L5.UA
	}
	cl := claim.Parse(ua)
	if cl.OS == "" {
		return signal.Signal{}, false
	}
	var best float64
	var names [6]string
	n := 0
	hit := func(name string, score float64) {
		if n < len(names) {
			names[n] = name
		}
		n++
		if score > best {
			best = score
		}
	}
	var renderer, vendor string
	if l4 := rc.Sensor.L4; l4 != nil && l4.WebGL != nil {
		renderer, vendor = l4.WebGL.Renderer, l4.WebGL.Vendor
	}
	hasR := func(sub string) bool { return claim.ContainsFold(renderer, sub) || claim.ContainsFold(vendor, sub) }
	d3d := renderer != "" && (hasR("direct3d") || hasR("d3d11") || hasR("d3d9"))
	apple := renderer != "" && hasR("apple")

	switch {
	case cl.Safari && cl.OS != claim.MacOS && cl.OS != claim.IOS && !strings.Contains(ua, "Version/4."):
		hit("safari_on_"+cl.OS, 0.9)
	}
	switch cl.OS {
	case claim.IOS:
		if renderer != "" && !apple {
			hit("ios_non_apple_gpu", 0.9)
		}
	case claim.MacOS:
		if d3d {
			hit("macos_direct3d", 0.9)
		}
	case claim.Windows:
		if apple {
			hit("windows_apple_gpu", 0.85)
		}
	case claim.Android, claim.Linux, claim.ChromeOS:
		if d3d || apple {
			hit(cl.OS+"_d3d_or_apple_gpu", 0.85)
		}
	}
	if hw := rc.Sensor.L4; hw != nil && hw.HW != nil {
		if p := platformOS(hw.HW.Platform); p != "" && !osCompatible2(p, cl.OS) {
			hit("platform_vs_ua_os", 0.85)
		}
		if cl.Phone && hw.HW.Touch != nil && *hw.HW.Touch == 0 && hw.Screen != nil &&
			hw.Screen.W != nil && hw.Screen.H != nil && *hw.Screen.W >= 1000 && *hw.Screen.H >= 600 {
			hit("phone_ua_desktop_screen_no_touch", 0.85)
		}
	}
	// No iOS / Safari / Firefox browser implements userAgentData (checked on
	// Firefox 159 and WebKit 27.2 in the T-021 fixtures): its presence under such a
	// UA is a Chromium wearing a costume.
	if rc.Sensor.L5 != nil && rc.Sensor.L5.UAData != nil && (cl.Engine == claim.WebKit || cl.Engine == claim.Gecko) {
		hit("uadata_on_non_chromium_ua", 0.85)
	}
	if n == 0 {
		return signal.Signal{}, false
	}
	score := best + 0.05*float64(n-1)
	if score > 1 {
		score = 1
	}
	k := n
	if k > len(names) {
		k = len(names)
	}
	return signal.Signal{ID: IDPlatform, Layer: signal.LayerConsistency, Score: score, Confidence: 0.9,
		Detail: "impossible OS / browser / hardware combination", Evidence: map[string]string{"rules": strings.Join(names[:k], ",")}}, true
}

// osCompatible2 is osCompatible for navigator.platform families: iPadOS desktop
// mode reports a Mac platform, so an iOS UA (old iPad mode) may carry MacIntel.
func osCompatible2(platform, uaOS string) bool {
	if osCompatible(platform, uaOS) {
		return true
	}
	return platform == claim.MacOS && uaOS == claim.IOS
}

// ---- l5.rtt.proxy_chain ----

// rttProxy: only with a TCP RTT. The browser's HTTP round trips (Resource
// Timing, request -> first byte, three samples on one connection) should be
// close to the kernel's TCP RTT to the *peer*; a TCP terminator near the edge
// in front of a distant browser makes the HTTP RTT much larger. Median of 3
// (the first sample carries connection setup), minimum of 2.
//
//	excess  = median - tcp            must exceed 60 ms
//	ratio   = median / max(tcp, 5)    must reach 4
//	score   = min((ratio-4)/8 + 0.3, 1, excess/200)
func rttProxy(rc *signal.RequestContext, l5 *signal.SensorL5) (signal.Signal, bool) {
	raw := rc.Attrs[signal.AttrTCPRTTMs]
	if raw == "" || len(l5.RTT) < 2 {
		return signal.Signal{}, false
	}
	tcp, err := strconv.ParseFloat(raw, 64)
	if err != nil || tcp < 0 || tcp > 10000 {
		return signal.Signal{}, false
	}
	var a [3]float64
	k := 0
	for _, r := range l5.RTT {
		if r > 0 && r < 10000 && k < len(a) {
			a[k] = r
			k++
		}
	}
	var med float64
	switch k {
	case 2:
		med = min(a[0], a[1])
	case 3:
		med = a[0] + a[1] + a[2] - min(a[0], a[1], a[2]) - max(a[0], a[1], a[2])
	default:
		return signal.Signal{}, false
	}
	excess := med - tcp
	ratio := med / max(tcp, 5)
	if excess <= 60 || ratio < 4 {
		return signal.Signal{}, false
	}
	score := min((ratio-4)/8+0.3, 1, excess/200)
	return signal.Signal{ID: IDRTTProxy, Layer: signal.LayerConsistency, Score: score, Confidence: 0.6,
		Detail:   "HTTP round trips far exceed the TCP RTT",
		Evidence: map[string]string{"httpMs": strconv.Itoa(int(med)), "tcpMs": strconv.Itoa(int(tcp))}}, true
}

// ---- l5.tls.sensor_mismatch ----

func class(f tlsfp.Family) string {
	if f.IsAutomation() {
		return "library"
	}
	return string(f)
}

// ja4Parts returns "<version><sni><ciphers><alpn>" of the JA4_a section without
// the transport letter (TCP vs QUIC) and without the extension count (resumption
// and padding change it).
func ja4Parts(j string) (a string, ok bool) {
	if len(j) < 11 || j[10] != '_' {
		return "", false
	}
	return j[1:6] + j[8:10], true
}

// tlsMismatch compares the TLS family of the page request (attr "ja4") with that
// of the sensor POST (attr "ja4_sensor"). Families come from exact JA4 entries
// of the tlsfp profiles; the sensor side also from its raw ClientHello when
// available. Exact strings are not compared: extension order randomisation,
// resumption and connection reuse change them within one browser.
func (c *collector) tlsMismatch(rc *signal.RequestContext) (signal.Signal, bool) {
	page, sens := rc.Attrs["ja4"], rc.Attrs[signal.AttrJA4Sensor]
	if page == "" || sens == "" || page == sens {
		return signal.Signal{}, false
	}
	pf, pok := c.ja4[page]
	sf, sok := c.ja4[sens]
	conf := 0.95
	if !sok && rc.TLS != nil && len(rc.TLS.RawClientHello) > 0 {
		if ch, err := tlsfp.Parse(rc.TLS.RawClientHello); err == nil {
			if cls := c.db.Classify(ch); cls.Family != tlsfp.FamilyUnknown {
				sf, sok, conf = cls.Family, true, 0.7*cls.Confidence
			}
		}
	}
	if pok && sok {
		if class(pf) == class(sf) {
			return signal.Signal{}, false
		}
		return signal.Signal{ID: IDTLSSensor, Layer: signal.LayerConsistency, Score: 1, Confidence: conf,
			Detail: "page request and sensor POST use different TLS stacks", Evidence: map[string]string{"page": string(pf), "sensor": string(sf)}}, true
	}
	if pok || sok {
		return signal.Signal{}, false // one side unclassified: no evidence
	}
	// Neither side is known: only a clearly different hello shape (TLS version,
	// SNI flag, cipher count, ALPN) is weak evidence.
	pa, ok1 := ja4Parts(page)
	sa, ok2 := ja4Parts(sens)
	if !ok1 || !ok2 || pa == sa {
		return signal.Signal{}, false
	}
	return signal.Signal{ID: IDTLSSensor, Layer: signal.LayerConsistency, Score: 0.3, Confidence: 0.4,
		Detail: "page request and sensor POST ClientHello shapes differ"}, true
}
