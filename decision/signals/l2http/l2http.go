// Package l2http implements the layer-2 (HTTP protocol) signal collector:
// automation-tool user agents, header-order, Sec-Fetch, Client Hints, HTTP/2
// fingerprint and Accept-header consistency against the browser the request
// claims to be.
package l2http

import (
	"context"
	"strings"

	"antibot/decision/fingerprint/h2fp"
	"antibot/decision/signal"
)

// Signal IDs.
const (
	IDAutomationTool  = "l2.ua.automation_tool"
	IDOrderMismatch   = "l2.headers.order_mismatch"
	IDSecFetchMissing = "l2.secfetch.missing"
	IDCHInconsistent  = "l2.ch.inconsistent"
	IDH2Mismatch      = "l2.h2.fingerprint_mismatch"
	IDAcceptAnomaly   = "l2.headers.accept_anomaly"
)

var defs = []signal.Def{
	{ID: IDAutomationTool, Layer: signal.LayerHTTP, DefaultWeight: 4.0, Category: signal.CatAutomationTool, Veto: signal.VetoBot,
		Description: "User-Agent is an unambiguous HTTP library, scanner or headless tool (curl, python-requests, Go-http-client, HeadlessChrome, empty UA...)"},
	{ID: IDOrderMismatch, Layer: signal.LayerHTTP, DefaultWeight: 2.0, Category: signal.CatUnknownBot,
		Description: "Relative order of request headers is inconsistent with the claimed browser family"},
	{ID: IDSecFetchMissing, Layer: signal.LayerHTTP, DefaultWeight: 1.8, Category: signal.CatUnknownBot,
		Description: "Browser navigation lacks Sec-Fetch-Site/Mode/Dest, or sends an impossible Sec-Fetch combination"},
	{ID: IDCHInconsistent, Layer: signal.LayerHTTP, DefaultWeight: 2.5, Category: signal.CatUnknownBot, Veto: signal.VetoBot,
		Description: "Client Hints (sec-ch-ua*) missing or inconsistent with the User-Agent (platform, mobile flag, brand version)"},
	{ID: IDH2Mismatch, Layer: signal.LayerHTTP, DefaultWeight: 2.5, Category: signal.CatUnknownBot,
		Description: "HTTP/2 SETTINGS/WINDOW_UPDATE/pseudo-header fingerprint (Akamai format) does not match the claimed browser family"},
	{ID: IDAcceptAnomaly, Layer: signal.LayerHTTP, DefaultWeight: 1.5, Category: signal.CatUnknownBot,
		Description: "Browser navigation with Accept: */*, or missing Accept-Language / Accept-Encoding (or no gzip)"},
}

type collector struct{ profiles *h2fp.ProfileDB }

// New returns the L2 HTTP collector. profiles may be nil, in which case the
// embedded profile set is used.
func New(profiles *h2fp.ProfileDB) signal.Collector {
	if profiles == nil {
		profiles, _ = h2fp.DefaultProfileDB() // embedded + tested; nil on error disables profile checks
	}
	return &collector{profiles: profiles}
}

// Defs returns the signal Defs of the L2 HTTP collector (used by the catalogue generator).
func Defs() []signal.Def { return append([]signal.Def(nil), defs...) }

func (c *collector) Name() string { return "l2http" }

// Inline marks the collector as CPU-only: the engine runs it without a timeout (T-027b).
func (c *collector) Inline() bool        { return true }
func (c *collector) Layer() signal.Layer { return signal.LayerHTTP }
func (c *collector) Defs() []signal.Def  { return append([]signal.Def(nil), defs...) }

// Fingerprints returns the Akamai HTTP/2 fingerprint (empty without HTTP/2
// capture) and the short hash of our header-order fingerprint, for the edge to
// store in rc.Attrs["h2_fp"] and rc.Attrs["header_fp"].
func Fingerprints(rc *signal.RequestContext) (h2fp_, headerFP string) {
	if rc == nil {
		return "", ""
	}
	if rc.H2 != nil {
		if fp, err := h2fp.Akamai(rc.H2.Frames, rc.H2.PseudoHeaderOrder); err == nil {
			h2fp_ = fp
		}
	}
	if len(rc.Headers) > 0 {
		headerFP = h2fp.Hash(h2fp.HeaderOrder(rc.Headers))
	}
	return h2fp_, headerFP
}

// view holds the request headers the checks need, found in a single pass.
type view struct {
	accept, acceptLang, acceptEnc    string
	secSite, secMode, secDest        string
	ch, chMobile, chPlatform, xrw    string
	hasAccept, hasLang, hasEnc       bool
	hasSite, hasMode, hasDest, hasCH bool
	hasCHMobile, hasCHPlatform       bool
}

func scan(hs []signal.Header) view {
	var v view
	var buf [32]byte
	for i := range hs {
		name := hs[i].Name
		if len(name) < 6 || len(name) > len(buf) {
			continue
		}
		b := buf[:len(name)]
		for j := 0; j < len(name); j++ {
			ch := name[j]
			if ch >= 'A' && ch <= 'Z' {
				ch += 'a' - 'A'
			}
			b[j] = ch
		}
		val := hs[i].Value
		switch string(b) {
		case "accept":
			v.accept, v.hasAccept = val, true
		case "accept-language":
			v.acceptLang, v.hasLang = val, true
		case "accept-encoding":
			v.acceptEnc, v.hasEnc = val, true
		case "sec-fetch-site":
			v.secSite, v.hasSite = val, true
		case "sec-fetch-mode":
			v.secMode, v.hasMode = val, true
		case "sec-fetch-dest":
			v.secDest, v.hasDest = val, true
		case "sec-ch-ua":
			v.ch, v.hasCH = val, true
		case "sec-ch-ua-mobile":
			v.chMobile, v.hasCHMobile = val, true
		case "sec-ch-ua-platform":
			v.chPlatform, v.hasCHPlatform = val, true
		case "x-requested-with":
			v.xrw = val
		}
	}
	return v
}

// navigationLike reports whether the request looks like a browser navigation
// (the redirect hit) rather than an XHR/fetch/subresource.
func (v *view) navigationLike(rc *signal.RequestContext) bool {
	if rc.Method != "GET" {
		return false
	}
	if strings.EqualFold(v.xrw, "XMLHttpRequest") {
		return false
	}
	if v.hasMode {
		switch strings.ToLower(v.secMode) {
		case "cors", "no-cors", "same-origin", "websocket":
			// A real subresource/XHR always carries a non-document Sec-Fetch-Dest;
			// mode without dest (e.g. Node fetch) or dest=document is judged.
			return !v.hasDest || strings.EqualFold(v.secDest, "document")
		}
	}
	return true
}

func secure(rc *signal.RequestContext) bool {
	return rc.TLS != nil || rc.H2 != nil || rc.Proto == "HTTP/2.0"
}

// Collect implements signal.Collector.
func (c *collector) Collect(ctx context.Context, rc *signal.RequestContext) ([]signal.Signal, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if rc == nil {
		return nil, nil
	}
	lowerUA := strings.ToLower(rc.UserAgent)
	if tok, headless, ok := matchTool(rc.UserAgent, lowerUA); ok {
		s := signal.Signal{ID: IDAutomationTool, Layer: signal.LayerHTTP, Score: 1, Confidence: 1, Veto: signal.VetoBot,
			Category: signal.CatAutomationTool, Detail: "automation tool user agent: " + tok,
			Evidence: map[string]string{"match": tok}}
		if headless {
			s.Category = signal.CatHeadless
		}
		return []signal.Signal{s}, nil
	}

	cl := claimOf(rc, lowerUA)
	if !cl.isBrowser() {
		return nil, nil
	}
	v := scan(rc.Headers)
	if !v.navigationLike(rc) {
		return nil, nil
	}
	var out []signal.Signal
	isH2 := rc.H2 != nil || rc.Proto == "HTTP/2.0"

	if s, ok := c.h2Check(rc, &cl); ok {
		out = append(out, s)
	}
	if s, ok := c.orderCheck(rc, &cl, isH2); ok {
		out = append(out, s)
	}
	if s, ok := secFetchCheck(rc, &cl, &v); ok {
		out = append(out, s)
	}
	out = chCheck(out, rc, &cl, &v)
	if s, ok := acceptCheck(&cl, &v); ok {
		out = append(out, s)
	}
	return out, nil
}

func (c *collector) h2Check(rc *signal.RequestContext, cl *claim) (signal.Signal, bool) {
	if rc.H2 == nil || c.profiles == nil {
		return signal.Signal{}, false
	}
	p, ok := c.profiles.Profile(cl.family())
	if !ok {
		return signal.Signal{}, false
	}
	fp, err := h2fp.Akamai(rc.H2.Frames, rc.H2.PseudoHeaderOrder)
	if err != nil {
		return signal.Signal{}, false
	}
	var score float64
	switch p.MatchAkamai(fp) {
	case h2fp.MatchExact:
		return signal.Signal{}, false
	case h2fp.MatchLayout:
		score = 0.3 // same layout, new values: likely a browser update
	case h2fp.MatchPseudo:
		score = 0.6
	default:
		score = 1
	}
	return signal.Signal{ID: IDH2Mismatch, Layer: signal.LayerHTTP, Score: score, Confidence: 0.9,
		Detail:   "HTTP/2 fingerprint does not match claimed " + cl.family(),
		Evidence: map[string]string{"h2_fp": fp, "family": cl.family()}}, true
}

func (c *collector) orderCheck(rc *signal.RequestContext, cl *claim, isH2 bool) (signal.Signal, bool) {
	if c.profiles == nil || rc.Transport == "h3" { // HTTP/3 headers arrive as a map: no wire order to judge (T-050)
		return signal.Signal{}, false
	}
	p, ok := c.profiles.Profile(cl.family())
	if !ok {
		return signal.Signal{}, false
	}
	proto := h2fp.ProtoH1
	if isH2 {
		proto = h2fp.ProtoH2
	}
	if !p.HasOrder(proto) {
		return signal.Signal{}, false
	}
	res := p.CheckOrderVariants(proto, rc.Headers)
	if !res.Mismatch() {
		return signal.Signal{}, false
	}
	return signal.Signal{ID: IDOrderMismatch, Layer: signal.LayerHTTP, Score: p.OrderConfidence, Confidence: 0.9,
		Detail: "header order inconsistent with claimed " + cl.family(),
		Evidence: map[string]string{"family": cl.family(), "header_fp": h2fp.Hash(h2fp.HeaderOrder(rc.Headers)),
			"violations": itoa(res.Violations)}}, true
}

func secFetchCheck(rc *signal.RequestContext, cl *claim, v *view) (signal.Signal, bool) {
	if !secure(rc) {
		return signal.Signal{}, false // browsers only send Sec-Fetch to trustworthy origins
	}
	// Impossible combinations are flagged for any browser that sends the headers.
	mode := strings.ToLower(v.secMode)
	dest := strings.ToLower(v.secDest)
	if v.hasMode && v.hasDest {
		impossible := false
		switch {
		case dest == "document" && mode != "navigate":
			impossible = true
		case mode == "navigate":
			switch dest {
			case "document", "iframe", "frame", "embed", "object", "fencedframe":
			default:
				impossible = true
			}
		}
		if impossible {
			return signal.Signal{ID: IDSecFetchMissing, Layer: signal.LayerHTTP, Score: 1, Confidence: 0.9,
				Detail:   "impossible Sec-Fetch combination for a navigation",
				Evidence: map[string]string{"mode": mode, "dest": dest}}, true
		}
	}
	if !cl.supportsSecFetch() {
		return signal.Signal{}, false
	}
	missing := 0
	if !v.hasSite {
		missing++
	}
	if !v.hasMode {
		missing++
	}
	if !v.hasDest {
		missing++
	}
	if missing == 0 {
		return signal.Signal{}, false
	}
	score, conf := 0.6, 0.8
	if missing == 3 {
		score, conf = 1, 0.9
	}
	return signal.Signal{ID: IDSecFetchMissing, Layer: signal.LayerHTTP, Score: score, Confidence: conf,
		Detail:   "browser navigation without Sec-Fetch-* headers",
		Evidence: map[string]string{"missing": itoa(missing), "family": cl.family()}}, true
}

func chCheck(out []signal.Signal, rc *signal.RequestContext, cl *claim, v *view) []signal.Signal {
	if !secure(rc) {
		return out
	}
	switch cl.engine {
	case "gecko", "webkit":
		// Firefox and every WebKit client never send sec-ch-ua.
		if v.hasCH {
			out = append(out, signal.Signal{ID: IDCHInconsistent, Layer: signal.LayerHTTP, Score: 1, Confidence: 0.8,
				Detail: "sec-ch-ua sent by a " + cl.engine + " client"})
		}
		return out
	case "blink":
	default:
		return out
	}
	if cl.webview || cl.major < 89 {
		return out // WebView sends no hints; Chromium < 89 had none
	}
	if !v.hasCH || !v.hasCHMobile || !v.hasCHPlatform {
		// No client hints AT ALL next to a complete Sec-Fetch-* set is what a Chromium with JavaScript disabled sends (Chromium
		// gates client hints on the JavaScript content setting; measured with the harness' nojs profile, T-027b), so it is only
		// half as suspicious. Partial hints, or no hints without Sec-Fetch-*, keep the full score.
		score := 1.0
		if !v.hasCH && !v.hasCHMobile && !v.hasCHPlatform && v.hasSite && v.hasMode && v.hasDest {
			score = 0.5
		}
		return append(out, signal.Signal{ID: IDCHInconsistent, Layer: signal.LayerHTTP, Score: score, Confidence: 0.85,
			Detail: "Chromium >= 89 over HTTPS without sec-ch-ua headers"})
	}
	if containsFold(v.ch, "headlesschrome") {
		return append(out, signal.Signal{ID: IDCHInconsistent, Layer: signal.LayerHTTP, Score: 1, Confidence: 1,
			Veto: signal.VetoBot, Category: signal.CatHeadless, Detail: "sec-ch-ua brand is HeadlessChrome"})
	}
	var why string
	if want := expectedPlatform(cl.os); want != "" {
		got := strings.Trim(v.chPlatform, "\" ")
		if !strings.EqualFold(got, want) && !(want == "Chrome OS" && strings.EqualFold(got, "ChromeOS")) {
			why = "platform"
		}
	}
	if m := strings.TrimSpace(v.chMobile); (m == "?1") != cl.mobile && (m == "?1" || m == "?0") {
		why = join(why, "mobile")
	}
	if bm := brandMajor(v.ch, "\"Chromium\";v=\""); bm > 0 && cl.major > 0 && bm != cl.major {
		why = join(why, "brand_version")
	}
	if why == "" {
		return out
	}
	return append(out, signal.Signal{ID: IDCHInconsistent, Layer: signal.LayerHTTP, Score: 1, Confidence: 0.9,
		Detail: "Client Hints inconsistent with User-Agent: " + why, Evidence: map[string]string{"fields": why}})
}

func join(a, b string) string {
	if a == "" {
		return b
	}
	return a + "," + b
}

func expectedPlatform(os string) string {
	switch os {
	case "windows":
		return "Windows"
	case "macos":
		return "macOS"
	case "linux":
		return "Linux"
	case "android":
		return "Android"
	case "chromeos":
		return "Chrome OS"
	}
	return ""
}

func brandMajor(ch, key string) int {
	i := strings.Index(ch, key)
	if i < 0 {
		return 0
	}
	n := 0
	for i += len(key); i < len(ch) && ch[i] >= '0' && ch[i] <= '9'; i++ {
		n = n*10 + int(ch[i]-'0')
		if n > 100000 {
			return 0
		}
	}
	return n
}

func acceptCheck(cl *claim, v *view) (signal.Signal, bool) {
	if v.hasDest {
		d := strings.ToLower(v.secDest)
		if d != "document" && d != "iframe" && d != "frame" {
			return signal.Signal{}, false
		}
	}
	var score float64
	var why string
	if !v.hasAccept || strings.TrimSpace(v.accept) == "*/*" || !containsFold(v.accept, "text/html") {
		score += 0.8
		why = "accept"
	}
	if !v.hasLang || strings.TrimSpace(v.acceptLang) == "" {
		score += 0.5
		why = join(why, "accept-language")
	}
	if !v.hasEnc || !containsFold(v.acceptEnc, "gzip") {
		score += 0.5
		why = join(why, "accept-encoding")
	}
	if score == 0 {
		return signal.Signal{}, false
	}
	if score > 1 {
		score = 1
	}
	return signal.Signal{ID: IDAcceptAnomaly, Layer: signal.LayerHTTP, Score: score, Confidence: 0.85,
		Detail: "browser navigation with anomalous " + why, Evidence: map[string]string{"fields": why}}, true
}
