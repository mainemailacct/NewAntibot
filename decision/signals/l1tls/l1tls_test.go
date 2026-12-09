package l1tls

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"antibot/decision/fingerprint/tlsfp"
	"antibot/decision/signal"
)

const (
	uaChrome  = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
	uaFirefox = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:120.0) Gecko/20100101 Firefox/120.0"
	uaCriOS   = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/120.0.0.0 Mobile/15E148 Safari/604.1"
	uaSafari  = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15"
	uaWebView = "Mozilla/5.0 (Linux; Android 13; Pixel 7 Build/TQ3A; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/120.0.0.0 Mobile Safari/537.36"
	uaSamsung = "Mozilla/5.0 (Linux; Android 13; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/23.0 Chrome/115.0.0.0 Mobile Safari/537.36"
	uaPython  = "python-requests/2.31.0"
)

func fixture(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "fingerprint", "tlsfp", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// ja4Fixture loads a FoxIO JA4 vector. That data is not part of the public
// repository (see decision/fingerprint/tlsfp/testdata/README.md), so a missing
// file skips the dependent assertion instead of failing it.
func ja4Fixture(t testing.TB, name string) ([]byte, bool) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "fingerprint", "tlsfp", "testdata", "ja4", name))
	if err != nil {
		t.Logf("skipping %s: FoxIO test data not present (run scripts/fetch-ja4-vectors.sh)", name)
		return nil, false
	}
	return b, true
}

func req(raw []byte, ua string) *signal.RequestContext {
	rc := &signal.RequestContext{UserAgent: ua, Host: "example.com", Proto: "HTTP/2.0"}
	if raw != nil {
		rc.TLS = &signal.TLSInfo{RawClientHello: raw}
	}
	return rc
}

func ids(sigs []signal.Signal) map[string]signal.Signal {
	m := map[string]signal.Signal{}
	for _, s := range sigs {
		m[s.ID] = s
	}
	return m
}

// collectCase is one TestCollect row: the request and the signal IDs that must /
// must not be emitted for it.
type collectCase struct {
	name    string
	rc      *signal.RequestContext
	want    []string
	notWant []string
}

func TestCollect(t *testing.T) {
	c := New(nil)
	chrome := fixture(t, "captures/chromium-playwright-headed.bin")
	firefox := fixture(t, "captures/firefox-playwright.bin")
	pyreq := fixture(t, "captures/python-requests.bin")
	gohttp := fixture(t, "captures/go-nethttp.bin")
	safari, haveSafari := ja4Fixture(t, "macos_tcp_flags_61311.bin")
	legacy, haveLegacy := ja4Fixture(t, "https3-301-get_62599.bin")

	cases := []collectCase{
		{"plaintext", req(nil, uaChrome), []string{IDPlaintext}, []string{IDAutomationLib}},
		{"chrome match", req(chrome, uaChrome), []string{IDBrowserMatch}, []string{IDUAMismatch, IDAutomationLib, IDLegacy}},
		{"firefox match", req(firefox, uaFirefox), []string{IDBrowserMatch}, []string{IDUAMismatch}},
		{"android webview is chromium", req(chrome, uaWebView), []string{IDBrowserMatch}, []string{IDUAMismatch}},
		{"samsung is chromium", req(chrome, uaSamsung), []string{IDBrowserMatch}, []string{IDUAMismatch}},
		{"CriOS UA with chromium TLS is a mismatch", req(chrome, uaCriOS), []string{IDUAMismatch}, []string{IDBrowserMatch}},
		{"firefox UA over chromium TLS", req(chrome, uaFirefox), []string{IDUAMismatch}, nil},
		{"python requests with chrome UA", req(pyreq, uaChrome), []string{IDAutomationLib, IDUAMismatch}, []string{IDBrowserMatch}},
		{"go with chrome UA", req(gohttp, uaChrome), []string{IDAutomationLib, IDUAMismatch}, nil},
		{"honest python UA", req(pyreq, uaPython), []string{IDAutomationLib}, []string{IDUAMismatch}},
		{"junk hello", req([]byte{1, 0, 0, 1, 9}, uaChrome), nil, []string{IDAutomationLib, IDPlaintext}},
	}
	// Safari / legacy vectors come from the FoxIO ja4 set, which is not shipped.
	if haveSafari {
		cases = append(cases,
			collectCase{"iOS CriOS over WebKit TLS", req(safari, uaCriOS), []string{IDBrowserMatch}, []string{IDUAMismatch}},
			collectCase{"safari match", req(safari, uaSafari), []string{IDBrowserMatch}, []string{IDUAMismatch}},
		)
	}
	if haveLegacy {
		cases = append(cases, collectCase{"legacy TLS 1.0", req(legacy, uaChrome), []string{IDLegacy}, nil})
	}
	for _, tc := range cases {
		sigs, err := c.Collect(context.Background(), tc.rc)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		got := ids(sigs)
		for _, id := range tc.want {
			if _, ok := got[id]; !ok {
				t.Errorf("%s: missing %s (got %v)", tc.name, id, got)
			}
		}
		for _, id := range tc.notWant {
			if _, ok := got[id]; ok {
				t.Errorf("%s: unexpected %s", tc.name, id)
			}
		}
		for _, s := range sigs {
			if s.Score < 0 || s.Score > 1 || s.Confidence < 0 || s.Confidence > 1 || s.Layer != signal.LayerNetwork {
				t.Errorf("%s: bad signal %+v", tc.name, s)
			}
		}
	}
}

// Corporate TLS-intercepting proxy: unrecognised stack + Chrome UA must score low.
func TestCorporateProxyLowPoints(t *testing.T) {
	// Profile set that only knows GREASE-based Chromium: the Go hello is unrecognised.
	db, err := tlsfp.ParseProfiles([]byte(`{"profiles":[{"id":"x","family":"chromium","confidence":0.9,"match":{"grease":true,"cipher_prefix":["1301"]}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	c := New(db)
	sigs, _ := c.Collect(context.Background(), req(fixture(t, "captures/go-nethttp.bin"), uaChrome))
	m := ids(sigs)
	mm, ok := m[IDUAMismatch]
	if !ok {
		t.Fatalf("expected weak mismatch, got %v", m)
	}
	def := c.Defs()
	var w float64
	for _, d := range def {
		if d.ID == IDUAMismatch {
			w = d.DefaultWeight
		}
	}
	if pts := w * mm.Score * mm.Confidence; pts > 0.5 {
		t.Fatalf("proxy points too high: %v", pts)
	}
	if _, bad := m[IDAutomationLib]; bad {
		t.Fatal("unknown family must not be automation")
	}
}

func TestNoSNIBrowserAndIPHost(t *testing.T) {
	c := New(nil)
	raw, ok := ja4Fixture(t, "tls-handshake_50123.bin") // chromium hello without ALPN
	if !ok {
		t.Skip("FoxIO test data not present; run scripts/fetch-ja4-vectors.sh to enable")
	}
	sigs, _ := c.Collect(context.Background(), req(raw, uaChrome))
	if _, ok := ids(sigs)[IDLegacy]; !ok {
		t.Fatalf("browser without ALPN should be legacy-flagged: %v", ids(sigs))
	}
}

func TestDefsAndFingerprints(t *testing.T) {
	c := New(nil)
	want := map[string]float64{IDAutomationLib: 3, IDUAMismatch: 2.5, IDLegacy: 1.5, IDBrowserMatch: -0.5, IDPlaintext: 1}
	reg := signal.NewRegistry()
	if err := reg.Register(c.Defs()...); err != nil {
		t.Fatal(err)
	}
	for id, w := range want {
		d, ok := reg.Lookup(id)
		if !ok || d.DefaultWeight != w {
			t.Errorf("%s: %v %v", id, d, ok)
		}
	}
	if c.Layer() != signal.LayerNetwork || c.Name() == "" {
		t.Fatal("meta")
	}
	// The JA4 reference vector comes from the FoxIO set, which is not shipped: check it only when present,
	// and keep the rest of this test running either way.
	if raw, ok := ja4Fixture(t, "tls-handshake_50112.bin"); ok {
		rc := req(raw, uaChrome)
		ja4, ja3 := Fingerprints(rc)
		if ja4 != "t13d1516h2_8daaf6152771_e5627efa2ab1" || len(ja3) != 32 {
			t.Fatal(ja4, ja3)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := c.Collect(ctx, rc); err == nil {
			t.Fatal("cancelled ctx must error")
		}
	}
	if a, b := Fingerprints(req(nil, "")); a != "" || b != "" {
		t.Fatal("plaintext fingerprints")
	}
	if a, _ := Fingerprints(nil); a != "" {
		t.Fatal("nil rc")
	}
}

func TestClaimedEngine(t *testing.T) {
	cases := map[string]tlsfp.Family{
		uaChrome: tlsfp.FamilyChromium, uaFirefox: tlsfp.FamilyFirefox, uaCriOS: tlsfp.FamilySafari,
		uaSafari: tlsfp.FamilySafari, uaWebView: tlsfp.FamilyChromium, uaSamsung: tlsfp.FamilyChromium,
		uaPython: "", "": "", "curl/8.0": "",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/120.0 Mobile/15E148 Safari/605.1.15": tlsfp.FamilySafari,
		"Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36 EdgA/120.0":          tlsfp.FamilyChromium,
		"Mozilla/5.0 (Android 13; Mobile; rv:120.0) Gecko/120.0 Firefox/120.0":                                                                      tlsfp.FamilyFirefox,
	}
	for ua, want := range cases {
		if got := ClaimedEngine(ua, signal.DeviceInfo{}); got != want {
			t.Errorf("%q: %q want %q", ua, got, want)
		}
	}
}

func TestHostIsIP(t *testing.T) {
	for h, want := range map[string]bool{"1.2.3.4": true, "1.2.3.4:8443": true, "[::1]:443": true, "example.com": false, "example.com:443": false} {
		if hostIsIP(h) != want {
			t.Errorf("%s", h)
		}
	}
}

func BenchmarkCollect(b *testing.B) {
	c := New(nil)
	rc := req(fixture(b, "captures/chromium-playwright-headed.bin"), uaChrome)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_, _ = c.Collect(context.Background(), rc)
	}
}
