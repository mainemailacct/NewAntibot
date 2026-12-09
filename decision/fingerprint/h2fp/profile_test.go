package h2fp

import (
	"os"
	"path/filepath"
	"testing"

	"antibot/decision/fingerprint/h2fp/h2fptest"
	"antibot/decision/signal"
)

func akamaiOf(t *testing.T, label string) (string, *h2fptest.Capture) {
	t.Helper()
	c, err := h2fptest.Load(label)
	if err != nil {
		t.Fatal(err)
	}
	fp, err := Akamai(c.H2().Frames, c.PseudoOrder)
	if err != nil {
		t.Fatal(err)
	}
	return fp, c
}

func TestEmbeddedProfiles(t *testing.T) {
	db, err := DefaultProfileDB()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"chromium-desktop", "chromium-android", "webview-android", "firefox", "safari-macos", "safari-ios"} {
		p, ok := db.Profile(n)
		if !ok {
			t.Fatalf("missing family %s", n)
		}
		if len(p.Akamai) == 0 || !p.HasOrder(ProtoH2) {
			t.Errorf("family %s incomplete", n)
		}
	}
	if _, ok := db.Profile("nope"); ok {
		t.Error("unexpected family")
	}
}

func TestMatchAkamaiOnFixtures(t *testing.T) {
	db := MustDefaultProfileDB()
	cases := []struct {
		label, family string
		want          Match
	}{
		{"playwright-chromium-headed", "chromium-desktop", MatchExact},
		{"playwright-chromium-headless", "chromium-desktop", MatchExact},
		{"edge-host", "chromium-desktop", MatchExact},
		{"edge-host", "chromium-android", MatchExact},
		{"playwright-firefox", "firefox", MatchExact},
		{"playwright-firefox", "chromium-desktop", MatchNone},
		{"playwright-chromium-headed", "firefox", MatchNone},
		{"playwright-chromium-headed", "safari-ios", MatchNone},
		{"curl-http2", "chromium-desktop", MatchNone},
		{"node-fetch", "chromium-desktop", MatchNone},
		{"python-httpx", "chromium-desktop", MatchPseudo},
		{"go-x-net-http2", "firefox", MatchNone},
	}
	for _, c := range cases {
		fp, _ := akamaiOf(t, c.label)
		p, _ := db.Profile(c.family)
		if got := p.MatchAkamai(fp); got != c.want {
			t.Errorf("%s vs %s: got %v want %v (%s)", c.label, c.family, got, c.want, fp)
		}
	}
	// Browser update changing a window size only -> layout match.
	p, _ := db.Profile("chromium-desktop")
	if got := p.MatchAkamai("1:65536;2:0;4:8388608;6:262144|15663105|0|m,a,s,p"); got != MatchLayout {
		t.Errorf("layout: got %v", got)
	}
	if got := p.MatchAkamai("1:65536;4:6291456|15663105|0|m,a,s,p"); got != MatchPseudo {
		t.Errorf("pseudo: got %v", got)
	}
	if got := p.MatchAkamai("garbage"); got != MatchNone {
		t.Errorf("garbage: got %v", got)
	}
}

func TestCheckOrderFixtures(t *testing.T) {
	db := MustDefaultProfileDB()
	chrome, _ := db.Profile("chromium-desktop")
	ff, _ := db.Profile("firefox")
	for _, l := range []string{"playwright-chromium-headed", "playwright-chromium-headless", "edge-host"} {
		_, c := akamaiOf(t, l)
		r := chrome.CheckOrder(ProtoH2, c.Headers)
		if !r.Conclusive() || r.Mismatch() {
			t.Errorf("%s: %+v", l, r)
		}
	}
	_, c := akamaiOf(t, "playwright-firefox")
	if r := ff.CheckOrder(ProtoH2, c.Headers); !r.Conclusive() || r.Mismatch() {
		t.Errorf("firefox: %+v", r)
	}
	if r := chrome.CheckOrder(ProtoH2, c.Headers); !r.Mismatch() {
		t.Errorf("firefox headers vs chromium profile should mismatch: %+v", r)
	}
	for _, l := range []string{"node-fetch", "curl-http2", "python-httpx", "go-x-net-http2"} {
		_, c := akamaiOf(t, l)
		r := chrome.CheckOrder(ProtoH2, c.Headers)
		if l == "node-fetch" && !r.Mismatch() {
			t.Errorf("node-fetch should mismatch: %+v", r)
		}
		if l != "node-fetch" && r.Conclusive() {
			t.Errorf("%s has too few browser headers to judge: %+v", l, r)
		}
	}
}

func hdrs(names ...string) []signal.Header {
	out := make([]signal.Header, len(names))
	for i, n := range names {
		out[i] = signal.Header{Name: n}
	}
	return out
}

func TestCheckOrderOptionalOmissions(t *testing.T) {
	chrome, _ := MustDefaultProfileDB().Profile("chromium-desktop")
	ok := [][]string{
		// minimal navigation: no priority, referer, cookie, sec-fetch-user, upgrade-insecure-requests
		{"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "user-agent", "accept", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "accept-encoding", "accept-language"},
		// with cookie/referer/dnt/sec-gpc/x-forwarded-for/via anywhere (not in profile)
		{"via", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "dnt", "upgrade-insecure-requests", "user-agent", "accept", "sec-gpc", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-user", "sec-fetch-dest", "referer", "accept-encoding", "accept-language", "cookie", "priority", "x-forwarded-for"},
		// upper-case h1 names
		{"Host", "Connection", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "User-Agent", "Accept", "Accept-Encoding", "Accept-Language"},
	}
	for i, names := range ok {
		proto := ProtoH2
		if names[0] == "Host" {
			proto = ProtoH1
		}
		if r := chrome.CheckOrder(proto, hdrs(names...)); r.Mismatch() || !r.Conclusive() {
			t.Errorf("case %d: %+v", i, r)
		}
	}
	bad := []string{"user-agent", "accept", "accept-language", "accept-encoding", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest"}
	if r := chrome.CheckOrder(ProtoH2, hdrs(bad...)); !r.Mismatch() {
		t.Errorf("Firefox-style order must mismatch Chromium: %+v", r)
	}
	if r := chrome.CheckOrder(ProtoH2, hdrs("user-agent", "accept")); r.Conclusive() {
		t.Error("two headers must be inconclusive")
	}
	if r := chrome.CheckOrder("h3", hdrs(bad...)); r.Known != 0 {
		t.Error("unknown proto must be ignored")
	}
}

func TestCheckOrderNoAlloc(t *testing.T) {
	chrome, _ := MustDefaultProfileDB().Profile("chromium-desktop")
	h := hdrs("sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "user-agent", "accept", "sec-fetch-site", "accept-encoding", "Accept-Language")
	if n := testing.AllocsPerRun(100, func() { chrome.CheckOrder(ProtoH2, h) }); n != 0 {
		t.Errorf("allocs = %v", n)
	}
}

func TestLoadProfileDBOverride(t *testing.T) {
	dir := t.TempDir()
	db, err := LoadProfileDB(dir) // no file -> embedded
	if err != nil || len(db.Families) < 6 {
		t.Fatalf("embedded fallback: %v", err)
	}
	custom := `{"version":1,"families":{"x":{"akamai":["1:1|00|0|m"],"orders":{"h2":["a","b"]},"order_confidence":1}}}`
	if err := os.WriteFile(filepath.Join(dir, ProfilesFile), []byte(custom), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err = LoadProfileDB(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := db.Profile("x"); !ok || len(db.Families) != 1 {
		t.Errorf("override not applied: %v", db.Names())
	}
	if err := os.WriteFile(filepath.Join(dir, ProfilesFile), []byte(`{"families":{"x":{"akamai":["bad"],"order_confidence":1}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadProfileDB(dir); err == nil {
		t.Error("expected error for bad fingerprint")
	}
	if _, err := LoadProfileDB(""); err != nil {
		t.Error(err)
	}
}

// T-027b: orders captured from normally launched Edge 157 / Chrome 157 (HTTP/2).
func TestChromiumRedirectHopOrder(t *testing.T) {
	chrome, _ := MustDefaultProfileDB().Profile("chromium-desktop")
	direct := hdrs("sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "upgrade-insecure-requests", "user-agent", "accept", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-user", "sec-fetch-dest", "accept-encoding", "accept-language", "priority")
	crossSite := hdrs("sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "upgrade-insecure-requests", "user-agent", "accept", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "referer", "accept-encoding", "accept-language", "priority")
	redirectHop := hdrs("upgrade-insecure-requests", "user-agent", "accept", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-user", "sec-fetch-dest", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "accept-encoding", "accept-language", "cookie", "priority")
	for name, h := range map[string][]signal.Header{"direct": direct, "cross-site": crossSite, "redirect hop": redirectHop} {
		if r := chrome.CheckOrderVariants(ProtoH2, h); r.Mismatch() {
			t.Errorf("%s must not mismatch: %+v", name, r)
		}
	}
	if r := chrome.CheckOrder(ProtoH2, redirectHop); !r.Mismatch() {
		t.Error("the redirect hop differs from the primary order (that is why the variant exists)")
	}
	// A client that matches neither order is still flagged.
	bad := hdrs("user-agent", "accept", "sec-fetch-site", "sec-ch-ua", "sec-fetch-mode", "sec-fetch-dest", "accept-language", "accept-encoding", "priority")
	if r := chrome.CheckOrderVariants(ProtoH2, bad); !r.Mismatch() {
		t.Errorf("mixed order must mismatch: %+v", r)
	}
}
