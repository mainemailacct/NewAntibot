package claim

import "testing"

func TestParse(t *testing.T) {
	tests := []struct {
		name string
		ua   string
		want Claim
	}{
		{"empty", "", Claim{}},
		{"chrome win", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36", Claim{OS: Windows, Engine: Blink}},
		{"edge", "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/131 Safari/537.36 Edg/131", Claim{OS: Windows, Engine: Blink}},
		{"firefox win", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0", Claim{OS: Windows, Engine: Gecko}},
		{"firefox ios", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 FxiOS/128 Mobile/15E148 Safari/605.1.15", Claim{OS: IOS, Engine: WebKit, Phone: true}},
		{"safari mac", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Version/17.5 Safari/605.1.15", Claim{OS: MacOS, Engine: WebKit, Safari: true}},
		{"safari iphone", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 Version/17.5 Mobile/15E148 Safari/604.1", Claim{OS: IOS, Engine: WebKit, Phone: true, Safari: true}},
		{"chrome ios", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 CriOS/131 Mobile/15E148 Safari/604.1", Claim{OS: IOS, Engine: WebKit, Phone: true}},
		{"ipad", "Mozilla/5.0 (iPad; CPU OS 17_5 like Mac OS X) AppleWebKit/605.1.15 Version/17.5 Mobile/15E148 Safari/604.1", Claim{OS: IOS, Engine: WebKit, Tablet: true, Safari: true}},
		{"fb webview ios", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 [FBAN/FBIOS]", Claim{OS: IOS, Engine: WebKit, Phone: true, WebV: true}},
		{"android phone", "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/131.0.0.0 Mobile Safari/537.36", Claim{OS: Android, Engine: Blink, Phone: true}},
		{"android tablet", "Mozilla/5.0 (Linux; Android 14; SM-X900) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36", Claim{OS: Android, Engine: Blink, Tablet: true}},
		{"android webview", "Mozilla/5.0 (Linux; Android 13; SM-A546B; wv) AppleWebKit/537.36 Version/4.0 Chrome/131 Mobile Safari/537.36", Claim{OS: Android, Engine: Blink, Phone: true, WebV: true}},
		{"chromeos", "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 Chrome/131 Safari/537.36", Claim{OS: ChromeOS, Engine: Blink}},
		{"linux firefox", "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0", Claim{OS: Linux, Engine: Gecko}},
		{"bare gecko", "Mozilla/5.0 (X11; Linux) Gecko/20100101", Claim{OS: Linux, Engine: Gecko}},
		{"webkit no safari token", "Mozilla/5.0 (Macintosh; Intel Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko)", Claim{OS: MacOS, Engine: WebKit, WebV: true}},
		{"curl", "curl/8.4.0", Claim{}},
	}
	for _, tc := range tests {
		if got := Parse(tc.ua); got != tc.want {
			t.Errorf("%s: got %+v want %+v", tc.name, got, tc.want)
		}
	}
	if !Parse("Mozilla/5.0 (Windows NT 10.0)").Desktop() || Parse("iPhone").Desktop() {
		t.Error("Desktop")
	}
}

func TestContainsFold(t *testing.T) {
	for _, tc := range []struct {
		s, sub string
		want   bool
	}{{"ANGLE (Google, SwiftShader driver)", "swiftshader", true}, {"abc", "abd", false}, {"ab", "abc", false}, {"", "a", false}, {"x", "", true}} {
		if got := ContainsFold(tc.s, tc.sub); got != tc.want {
			t.Errorf("%q %q", tc.s, tc.sub)
		}
	}
}
