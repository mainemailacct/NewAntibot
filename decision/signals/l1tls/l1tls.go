// Package l1tls emits L1 TLS-fingerprint signals: HTTP libraries, UA/TLS
// engine mismatches, legacy TLS and plaintext requests.
package l1tls

import (
	"context"
	"net/netip"
	"strings"

	"antibot/decision/fingerprint/tlsfp"
	"antibot/decision/signal"
)

// Signal IDs.
const (
	IDAutomationLib = "l1.tls.automation_lib"
	IDUAMismatch    = "l1.tls.ua_mismatch"
	IDLegacy        = "l1.tls.legacy"
	IDBrowserMatch  = "l1.tls.browser_match"
	IDPlaintext     = "l1.tls.plaintext"
)

type collector struct{ db *tlsfp.ProfileDB }

// New returns the L1 TLS collector. A nil profiles uses the embedded profiles.
func New(profiles *tlsfp.ProfileDB) signal.Collector {
	if profiles == nil {
		profiles = tlsfp.NewProfileDB()
	}
	return &collector{db: profiles}
}

func (c *collector) Name() string { return "l1tls" }

// Inline marks the collector as CPU-only: the engine runs it without a timeout (T-027b).
func (c *collector) Inline() bool        { return true }
func (c *collector) Layer() signal.Layer { return signal.LayerNetwork }

// Defs returns the signal Defs of the L1 TLS collector (used by the catalogue generator).
func Defs() []signal.Def { return (&collector{}).Defs() }

func (c *collector) Defs() []signal.Def {
	return []signal.Def{
		{ID: IDAutomationLib, Layer: signal.LayerNetwork, DefaultWeight: 3.0, Category: signal.CatAutomationTool, Description: "TLS stack is a known HTTP library"},
		{ID: IDUAMismatch, Layer: signal.LayerNetwork, DefaultWeight: 2.5, Category: signal.CatUnknownBot, Description: "User-Agent engine differs from TLS stack family"},
		{ID: IDLegacy, Layer: signal.LayerNetwork, DefaultWeight: 1.5, Category: signal.CatUnknownBot, Description: "TLS <= 1.1, or browser UA without SNI/ALPN"},
		{ID: IDBrowserMatch, Layer: signal.LayerNetwork, DefaultWeight: -0.5, Description: "TLS family matches the claimed browser engine"},
		{ID: IDPlaintext, Layer: signal.LayerNetwork, DefaultWeight: 1.0, Description: "Request arrived over plain HTTP"},
	}
}

// Fingerprints returns the JA4 and JA3 (md5) of the request's ClientHello for
// the edge to store in rc.Attrs["ja4"] / ["ja3"]; empty when unavailable.
func Fingerprints(rc *signal.RequestContext) (ja4, ja3 string) {
	if rc == nil || rc.TLS == nil || len(rc.TLS.RawClientHello) == 0 {
		return "", ""
	}
	ch, err := tlsfp.Parse(rc.TLS.RawClientHello)
	if err != nil {
		return "", ""
	}
	tr := byte('t')
	if strings.HasPrefix(rc.Proto, "HTTP/3") {
		tr = 'q'
	}
	_, ja3 = tlsfp.JA3(ch)
	return tlsfp.JA4(ch, tr), ja3
}

// ClaimedEngine returns the TLS family a browser User-Agent implies, or ""
// when the UA does not claim to be a browser. iOS browsers are all WebKit;
// Android WebView/Samsung/Edge/Opera/Brave are Chromium.
func ClaimedEngine(ua string, dev signal.DeviceInfo) tlsfp.Family {
	switch {
	case strings.Contains(ua, "iPhone") || strings.Contains(ua, "iPad") || strings.Contains(ua, "iPod") ||
		strings.Contains(ua, "CriOS/") || strings.Contains(ua, "FxiOS/") || strings.Contains(ua, "EdgiOS/") ||
		strings.Contains(ua, "OPiOS/") || dev.OS == "ios":
		return tlsfp.FamilySafari
	case !strings.HasPrefix(ua, "Mozilla/"):
		return ""
	case strings.Contains(ua, "Firefox/") || strings.Contains(ua, "Gecko/") && !strings.Contains(ua, "AppleWebKit"):
		return tlsfp.FamilyFirefox
	case strings.Contains(ua, "Chrome/") || strings.Contains(ua, "Chromium/") || strings.Contains(ua, "EdgA/") ||
		strings.Contains(ua, "Edg/") || strings.Contains(ua, "OPR/") || strings.Contains(ua, "SamsungBrowser/") ||
		strings.Contains(ua, "; wv)") || strings.Contains(ua, "HeadlessChrome/"):
		return tlsfp.FamilyChromium
	case strings.Contains(ua, "Safari/") && strings.Contains(ua, "Version/"):
		return tlsfp.FamilySafari
	case strings.Contains(ua, "AppleWebKit/"): // WKWebView / in-app browsers without Safari token
		return tlsfp.FamilySafari
	}
	return ""
}

func hostIsIP(host string) bool {
	h := host
	if strings.HasPrefix(h, "[") {
		if i := strings.IndexByte(h, ']'); i > 0 {
			h = h[1:i]
		}
	} else if i := strings.LastIndexByte(h, ':'); i > 0 && strings.Count(h, ":") == 1 {
		h = h[:i]
	}
	_, err := netip.ParseAddr(h)
	return err == nil
}

func (c *collector) Collect(ctx context.Context, rc *signal.RequestContext) ([]signal.Signal, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if rc.TLS == nil {
		return []signal.Signal{{ID: IDPlaintext, Layer: signal.LayerNetwork, Score: 1, Confidence: 1, Detail: "plain HTTP request"}}, nil
	}
	if len(rc.TLS.RawClientHello) == 0 {
		return nil, nil
	}
	ch, err := tlsfp.Parse(rc.TLS.RawClientHello)
	if err != nil {
		return nil, nil // unparseable hello: no evidence either way
	}
	cls := c.db.Classify(ch)
	claimed := ClaimedEngine(rc.UserAgent, rc.Enrich.Device)
	var out []signal.Signal
	ev := func() map[string]string {
		return map[string]string{"family": string(cls.Family), "profile": cls.Profile, "claimed": string(claimed)}
	}

	if cls.Family.IsAutomation() {
		out = append(out, signal.Signal{ID: IDAutomationLib, Layer: signal.LayerNetwork, Score: 1, Confidence: cls.Confidence,
			Detail: "TLS stack is " + cls.Family.Lib(), Evidence: ev()})
	}
	if claimed != "" {
		switch {
		case cls.Family.IsAutomation():
			out = append(out, signal.Signal{ID: IDUAMismatch, Layer: signal.LayerNetwork, Score: 1, Confidence: cls.Confidence,
				Detail: "browser User-Agent over a non-browser TLS stack", Evidence: ev()})
		case cls.Family.IsBrowser() && cls.Family != claimed:
			out = append(out, signal.Signal{ID: IDUAMismatch, Layer: signal.LayerNetwork, Score: 0.8, Confidence: 0.7 * cls.Confidence,
				Detail: "User-Agent engine differs from TLS engine", Evidence: ev()})
		case cls.Family == tlsfp.FamilyUnknown:
			// Corporate TLS-intercepting proxies look like this: stay weak.
			out = append(out, signal.Signal{ID: IDUAMismatch, Layer: signal.LayerNetwork, Score: 0.3, Confidence: 0.3,
				Detail: "unrecognised TLS stack with browser User-Agent", Evidence: ev()})
		case cls.Family == claimed && cls.Confidence >= 0.8:
			out = append(out, signal.Signal{ID: IDBrowserMatch, Layer: signal.LayerNetwork, Score: 1, Confidence: cls.Confidence,
				Detail: "TLS stack matches claimed browser engine", Evidence: ev()})
		}
	}
	if ch.MaxVersion() <= 0x0302 {
		out = append(out, signal.Signal{ID: IDLegacy, Layer: signal.LayerNetwork, Score: 1, Confidence: 0.9,
			Detail: "client offers TLS 1.1 or lower"})
	} else if claimed != "" && (len(ch.ALPN) == 0 || (ch.ServerName == "" && !hostIsIP(rc.Host))) {
		out = append(out, signal.Signal{ID: IDLegacy, Layer: signal.LayerNetwork, Score: 0.6, Confidence: 0.6,
			Detail: "browser User-Agent without SNI/ALPN"})
	}
	return out, nil
}
