package l1quic

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"antibot/decision/signal"
)

const (
	chromeUA  = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
	edgeUA    = chromeUA + " Edg/157.0.0.0"
	firefoxUA = "Mozilla/5.0 (Windows NT 10.0; Win64; rv:159.0) Gecko/20100101 Firefox/159.0"
	safariUA  = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15"

	// Captured fingerprints (profiles.json).
	chromiumJA4Q = "q13d0311h3_55b375c5d22e_653d80c3fe9d"
	chromiumQTP  = "a953f7839525_30000_1472_15728640_6291456_100_-_g"
	firefoxJA4Q  = "q13d0315h3_55b375c5d22e_dc5437974b47"
	firefoxQTP   = "d6724ec3b9e9_30000_-_25165824_12582912_100_8_g"
	quicgoJA4Q   = "q13d0313h3_55b375c5d22e_f902b76752af"
	quicgoQTP    = "e391fc8a1755_30000_1452_786432_524288_0_4_g"
	aioquicJA4Q  = "q13d0307h3_55b375c5d22e_1cecd519fee8"
	aioquicQTP   = "7d0883651326_60000_-_1048576_1048576_128_8_n"

	unknownJA4Q = "q13d0311h3_55b375c5d22e_111111111111"
	unknownQTP  = "222222222222_1_1_1_1_1_1_n"
)

func rc(ua, transport, ja4q, qtp string) *signal.RequestContext {
	r := &signal.RequestContext{UserAgent: ua, Transport: transport, Attrs: map[string]string{"transport": transport}}
	if ja4q != "" {
		r.Attrs[signal.AttrJA4Q] = ja4q
	}
	if qtp != "" {
		r.Attrs[signal.AttrQTP] = qtp
	}
	return r
}

func collect(t *testing.T, r *signal.RequestContext) map[string]signal.Signal {
	t.Helper()
	out, err := New(nil).Collect(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]signal.Signal{}
	for _, s := range out {
		m[s.ID] = s
	}
	return m
}

func TestBrowserProfilesAreSilent(t *testing.T) {
	for _, c := range []struct{ name, ua, ja4q, qtp string }{
		{"chromium", chromeUA, chromiumJA4Q, chromiumQTP},
		{"edge", edgeUA, chromiumJA4Q, chromiumQTP},
		{"firefox", firefoxUA, firefoxJA4Q, firefoxQTP},
		// Either value alone is enough to match: resumed handshakes change ja4q, tuned transports change qtp.
		{"chromium ja4q only", chromeUA, chromiumJA4Q, unknownQTP},
		{"chromium qtp only", chromeUA, "q13d0311h3_55b375c5d22e_000000000000", chromiumQTP},
		// SNI-less connections change section a only.
		{"chromium without SNI", chromeUA, "q13i0310h3_55b375c5d22e_653d80c3fe9d", unknownQTP},
		// Different parameter values on the same parameter set (hash prefix match).
		{"chromium tuned values", chromeUA, "q13d0311h3_55b375c5d22e_000000000000", "a953f7839525_60000_1472_1_1_1_-_g"},
	} {
		if got := collect(t, rc(c.ua, "h3", c.ja4q, c.qtp)); len(got) != 0 {
			t.Errorf("%s: unexpected signals %v", c.name, got)
		}
	}
}

func TestProfileMismatch(t *testing.T) {
	for name, r := range map[string]*signal.RequestContext{
		"firefox stack, chrome UA":   rc(chromeUA, "h3", firefoxJA4Q, firefoxQTP),
		"chromium stack, firefox UA": rc(firefoxUA, "h3", chromiumJA4Q, chromiumQTP),
		"unknown stack, chrome UA":   rc(chromeUA, "h3", unknownJA4Q, unknownQTP),
	} {
		got := collect(t, r)
		s, ok := got[IDProfileMismatch]
		if !ok || len(got) != 1 {
			t.Errorf("%s: signals %v", name, got)
			continue
		}
		if s.Score != 1 || s.Confidence <= 0 || s.Confidence > 0.8 || s.Evidence["claimed"] == "" {
			t.Errorf("%s: %+v", name, s)
		}
	}
}

func TestLibrary(t *testing.T) {
	for name, c := range map[string]struct{ ja4q, qtp, profile string }{
		"quic-go":           {quicgoJA4Q, quicgoQTP, "quic-go-0.66-client"},
		"aioquic":           {aioquicJA4Q, aioquicQTP, "aioquic-1.9.2-client"},
		"quic-go ja4q only": {quicgoJA4Q, "", "quic-go-0.66-client"},
		"aioquic qtp only":  {"", aioquicQTP, "aioquic-1.9.2-client"},
	} {
		// No browser claim: only the library signal.
		got := collect(t, rc("python-httpx/0.27", "h3", c.ja4q, c.qtp))
		s, ok := got[IDLibrary]
		if !ok || len(got) != 1 || s.Evidence["profile"] != c.profile {
			t.Errorf("%s: signals %v", name, got)
		}
		if c.ja4q != "" && c.qtp != "" && s.Confidence < 0.9 {
			t.Errorf("%s: both values matched but confidence %v", name, s.Confidence)
		}
		// Library behind a browser UA: library and mismatch.
		got = collect(t, rc(chromeUA, "h3", c.ja4q, c.qtp))
		if _, ok := got[IDLibrary]; !ok {
			t.Errorf("%s with chrome UA: no library signal: %v", name, got)
		}
		if _, ok := got[IDProfileMismatch]; !ok {
			t.Errorf("%s with chrome UA: no mismatch signal: %v", name, got)
		}
	}
}

func TestSilentCases(t *testing.T) {
	sensor := rc(chromeUA, "h3", quicgoJA4Q, quicgoQTP)
	sensor.Phase = signal.PhaseSensor
	cases := map[string]*signal.RequestContext{
		"h2 request":             rc(chromeUA, "h2", quicgoJA4Q, quicgoQTP),
		"h1 request":             rc(chromeUA, "h1", quicgoJA4Q, quicgoQTP),
		"no transport":           rc(chromeUA, "", quicgoJA4Q, quicgoQTP),
		"capture failed":         rc(chromeUA, "h3", "", ""),
		"family without profile": rc(safariUA, "h3", unknownJA4Q, unknownQTP),
		"non-browser UA":         rc("curl/8.9", "h3", unknownJA4Q, unknownQTP),
		"sensor phase":           sensor,
	}
	for name, r := range cases {
		if got := collect(t, r); len(got) != 0 {
			t.Errorf("%s: unexpected signals %v", name, got)
		}
	}
	// The transport attr alone (Transport field unset) is honoured too.
	r := rc(chromeUA, "", quicgoJA4Q, quicgoQTP)
	r.Attrs["transport"] = "h3"
	if got := collect(t, r); got[IDLibrary].ID == "" {
		t.Errorf("attr-only h3: %v", got)
	}
}

func TestContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := New(nil).Collect(ctx, rc(chromeUA, "h3", quicgoJA4Q, quicgoQTP)); err == nil {
		t.Fatal("cancelled context not honoured")
	}
}

func TestEmbeddedProfiles(t *testing.T) {
	db := NewProfileDB()
	seen := map[string]bool{}
	var browsers, libs int
	for _, p := range db.Profiles() {
		if seen[p.ID] {
			t.Errorf("duplicate id %s", p.ID)
		}
		seen[p.ID] = true
		if !strings.Contains(p.Source, "Captured") || p.Version == "" {
			t.Errorf("%s: missing source note or version", p.ID)
		}
		if p.Kind == KindBrowser {
			browsers++
		} else {
			libs++
		}
	}
	if browsers < 3 || libs < 2 {
		t.Fatalf("profiles: %d browsers, %d libraries", browsers, libs)
	}
	for _, fam := range []string{"chromium", "firefox"} {
		if !db.HasBrowserFamily(fam) {
			t.Errorf("no %s profile", fam)
		}
	}
	if db.HasBrowserFamily("safari") {
		t.Error("safari has no captured QUIC profile; the signal must stay silent for it")
	}
}

func TestParseProfilesRejectsBadFiles(t *testing.T) {
	for name, in := range map[string]string{
		"bad version": `{"version":2,"profiles":[]}`,
		"no source":   `{"version":1,"profiles":[{"id":"a","kind":"browser","family":"x","ja4q":["q13d0311h3_a_b"],"source":""}]}`,
		"bad kind":    `{"version":1,"profiles":[{"id":"a","kind":"bot","family":"x","ja4q":["q13d0311h3_a_b"],"source":"s"}]}`,
		"bad ja4q":    `{"version":1,"profiles":[{"id":"a","kind":"browser","family":"x","ja4q":["nope"],"source":"s"}]}`,
		"dup id":      `{"version":1,"profiles":[{"id":"a","kind":"browser","family":"x","qtp":["a"],"source":"s"},{"id":"a","kind":"browser","family":"x","qtp":["a"],"source":"s"}]}`,
		"no fp":       `{"version":1,"profiles":[{"id":"a","kind":"browser","family":"x","source":"s"}]}`,
		"not json":    `{`,
	} {
		if _, err := ParseProfiles([]byte(in)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestLoadProfileDBOverride(t *testing.T) {
	dir := t.TempDir()
	db, err := LoadProfileDB(dir)
	if err != nil || len(db.Profiles()) != len(NewProfileDB().Profiles()) {
		t.Fatalf("missing override must fall back to embedded: %v", err)
	}
	over := `{"version":1,"profiles":[{"id":"x","kind":"library","family":"x","qtp":["abcdef012345"],"source":"s"}]}`
	if err := os.WriteFile(filepath.Join(dir, DefaultProfileFileName), []byte(over), 0o600); err != nil {
		t.Fatal(err)
	}
	if db, err = LoadProfileDB(dir); err != nil || len(db.Profiles()) != 1 {
		t.Fatalf("override not loaded: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, DefaultProfileFileName), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = LoadProfileDB(dir); err == nil {
		t.Fatal("broken override accepted")
	}
}

// The Defs equal the committed catalogue (regenerate with: go run ./decision/cmd/catalog > contracts/signal-catalog.json).
func TestDefsEqualCatalogue(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "contracts", "signal-catalog.json"))
	if err != nil {
		t.Fatal(err)
	}
	var list []struct {
		ID            string  `json:"id"`
		Layer         int     `json:"layer"`
		DefaultWeight float64 `json:"defaultWeight"`
		Category      string  `json:"category"`
		Description   string  `json:"description"`
		Veto          string  `json:"veto"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	cat := map[string]int{}
	for i, e := range list {
		cat[e.ID] = i
	}
	reg := signal.NewRegistry()
	if err := reg.Register(Defs()...); err != nil {
		t.Fatal(err)
	}
	want := map[string]float64{IDProfileMismatch: 1.5, IDLibrary: 2.0} // architecture 17.1
	if len(Defs()) != len(want) {
		t.Fatalf("defs: %d", len(Defs()))
	}
	for _, d := range Defs() {
		if d.DefaultWeight != want[d.ID] {
			t.Errorf("%s weight %v, want %v", d.ID, d.DefaultWeight, want[d.ID])
		}
		i, ok := cat[d.ID]
		if !ok {
			t.Fatalf("%s missing from the catalogue", d.ID)
		}
		e := list[i]
		if e.Layer != int(d.Layer) || e.DefaultWeight != d.DefaultWeight || e.Category != string(d.Category) || e.Description != d.Description || e.Veto != "none" {
			t.Errorf("catalogue %+v != Def %+v", e, d)
		}
	}
}

func BenchmarkCollect(b *testing.B) {
	c := New(nil)
	r := rc(chromeUA, "h3", chromiumJA4Q, chromiumQTP)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_, _ = c.Collect(context.Background(), r)
	}
}

func TestProfileMismatchCategory(t *testing.T) {
	for _, d := range Defs() {
		if d.ID == IDProfileMismatch && d.Category != signal.CatSpoofedClient {
			t.Fatalf("category %q", d.Category)
		}
	}
	if signal.CatSpoofedClient != "spoofed_client" {
		t.Fatal("category value is part of the contract")
	}
}
