package tlsfp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type manifestEntry struct {
	File         string `json:"file"`
	Client       string `json:"client"`
	Basis        string `json:"basis"`
	ExpectFamily string `json:"expect_family"`
}

func loadManifest(t testing.TB) (caps, fox []manifestEntry) {
	t.Helper()
	b, err := os.ReadFile("testdata/captures/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		Clients []manifestEntry `json:"clients"`
		Fox     []manifestEntry `json:"foxio_labelled"`
	}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	// FoxIO-derived hellos live in testdata/ja4 (not part of the public export, see testdata/README.md).
	var present []manifestEntry
	for _, e := range m.Fox {
		if _, err := os.Stat(filepath.Join("testdata/captures", e.File)); err != nil {
			t.Logf("skipping %s: FoxIO test data not present (run scripts/fetch-ja4-vectors.sh)", e.File)
			continue
		}
		present = append(present, e)
	}
	return m.Clients, present
}

func TestParseAllFixtures(t *testing.T) {
	for _, pat := range []string{"testdata/captures/*.bin", "testdata/ja4/*.bin"} {
		fs, _ := filepath.Glob(pat)
		if len(fs) == 0 && pat == "testdata/ja4/*.bin" {
			t.Logf("skipping %s: FoxIO test data not present (run scripts/fetch-ja4-vectors.sh)", pat)
			continue
		}
		if len(fs) == 0 {
			t.Fatalf("no fixtures for %s", pat)
		}
		for _, f := range fs {
			raw, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			ch, err := Parse(raw)
			if err != nil {
				t.Errorf("%s: %v", f, err)
				continue
			}
			if len(ch.CipherSuites) == 0 {
				t.Errorf("%s: no ciphers", f)
			}
			if _, md5 := JA3(ch); len(md5) != 32 {
				t.Errorf("%s: bad ja3", f)
			}
		}
	}
}

func TestClassifyCapturedClients(t *testing.T) {
	db := NewProfileDB()
	caps, fox := loadManifest(t)
	if len(caps) < 8 {
		t.Fatalf("need >= 8 captured fixtures, have %d", len(caps))
	}
	for _, e := range append(caps, fox...) {
		raw, err := os.ReadFile(filepath.Join("testdata/captures", e.File))
		if err != nil {
			t.Fatal(err)
		}
		ch, err := Parse(raw)
		if err != nil {
			t.Fatalf("%s: %v", e.File, err)
		}
		c := db.Classify(ch)
		if string(c.Family) != e.ExpectFamily {
			t.Errorf("%s (%s %s): family %s (profile %s) want %s", e.File, e.Client, e.Basis, c.Family, c.Profile, e.ExpectFamily)
		}
		if c.Family != FamilyUnknown && c.Confidence < 0.5 {
			t.Errorf("%s: low confidence %v", e.File, c.Confidence)
		}
	}
}

// TestClassifyStructureOnly proves browsers classify without the exact-JA4 table
// (browser JA4s change across versions; structure must carry the weight).
func TestClassifyStructureOnly(t *testing.T) {
	db := NewProfileDB()
	for i := range db.profiles {
		db.profiles[i].JA4 = nil
	}
	db.ja4 = map[string]int{}
	caps, fox := loadManifest(t)
	for _, e := range append(caps, fox...) {
		raw, _ := os.ReadFile(filepath.Join("testdata/captures", e.File))
		ch, _ := Parse(raw)
		if c := db.Classify(ch); string(c.Family) != e.ExpectFamily {
			t.Errorf("%s: structural family %s want %s", e.File, c.Family, e.ExpectFamily)
		}
	}
}

func TestChromeExtensionShuffleStable(t *testing.T) {
	// Chrome randomizes extension order: JA3 changes, JA4 and family must not.
	a, _ := os.ReadFile("testdata/captures/chromium-playwright-headed.bin")
	ch, _ := Parse(a)
	j4 := JA4(ch, 't')
	j3a, _ := JA3(ch)
	for i, k := 0, len(ch.Extensions)-1; i < k; i, k = i+1, k-1 {
		ch.Extensions[i], ch.Extensions[k] = ch.Extensions[k], ch.Extensions[i]
	}
	j3b, _ := JA3(ch)
	if j3a == j3b {
		t.Fatal("JA3 should depend on extension order")
	}
	if JA4(ch, 't') != j4 {
		t.Fatal("JA4 must be extension-order independent")
	}
	if c := NewProfileDB().Classify(ch); c.Family != FamilyChromium {
		t.Fatal(c)
	}
}

func TestProfileDBValidation(t *testing.T) {
	bad := []string{
		`{`,
		`{"profiles":[{"id":"","family":"x","confidence":0.5,"match":{}}]}`,
		`{"profiles":[{"id":"a","family":"x","confidence":2,"match":{}}]}`,
		`{"profiles":[{"id":"a","family":"x","confidence":0.5}]}`,
		`{"profiles":[{"id":"a","family":"x","confidence":0.5,"match":{"cipher_prefix":["zz"]}}]}`,
		`{"profiles":[{"id":"a","family":"x","confidence":0.5,"match":{}},{"id":"a","family":"x","confidence":0.5,"match":{}}]}`,
	}
	for _, b := range bad {
		if _, err := ParseProfiles([]byte(b)); err == nil {
			t.Errorf("expected error for %s", b)
		}
	}
}

func TestLoadProfileDBOverride(t *testing.T) {
	dir := t.TempDir()
	if db, err := LoadProfileDB(dir); err != nil || len(db.Profiles()) < 10 {
		t.Fatalf("fallback to embedded: %v", err)
	}
	custom := `{"profiles":[{"id":"only","family":"automation:custom","confidence":0.9,"match":{"grease":false}}]}`
	if err := os.WriteFile(filepath.Join(dir, DefaultProfileFileName), []byte(custom), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := LoadProfileDB(dir)
	if err != nil || len(db.Profiles()) != 1 {
		t.Fatalf("override not used: %v", err)
	}
	raw, _ := os.ReadFile("testdata/captures/go-nethttp.bin")
	ch, _ := Parse(raw)
	if c := db.Classify(ch); c.Family != "automation:custom" {
		t.Fatal(c)
	}
	_ = os.WriteFile(filepath.Join(dir, DefaultProfileFileName), []byte("{"), 0o600)
	if _, err := LoadProfileDB(dir); err == nil {
		t.Fatal("invalid override must error")
	}
	if db, err := LoadProfileDB(""); err != nil || db == nil {
		t.Fatal("empty dir")
	}
}

func TestFamilyHelpers(t *testing.T) {
	f := Family("automation:go")
	if !f.IsAutomation() || f.Lib() != "go" || f.IsBrowser() {
		t.Fatal("helpers")
	}
	if !FamilyChromium.IsBrowser() || FamilyUnknown.IsBrowser() || FamilyUnknown.IsAutomation() {
		t.Fatal("helpers 2")
	}
	var nilDB *ProfileDB
	if nilDB.Classify(nil).Family != FamilyUnknown {
		t.Fatal("nil db")
	}
}

func BenchmarkParseJA4Classify(b *testing.B) {
	db := NewProfileDB()
	raw, err := os.ReadFile("testdata/captures/chromium-playwright-headed.bin")
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ch, err := Parse(raw)
		if err != nil {
			b.Fatal(err)
		}
		_ = JA4(ch, 't')
		_ = db.Classify(ch)
	}
}
