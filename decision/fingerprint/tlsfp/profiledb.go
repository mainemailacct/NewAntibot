package tlsfp

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Family is the classified TLS stack family of a client.
type Family string

// Families. Library families are "automation:<lib>".
const (
	FamilyChromium Family = "chromium"
	FamilyFirefox  Family = "firefox"
	FamilySafari   Family = "safari_webkit"
	FamilyUnknown  Family = "unknown"
	automationPfx         = "automation:"
)

// IsAutomation reports whether f is a known non-browser HTTP library.
func (f Family) IsAutomation() bool { return strings.HasPrefix(string(f), automationPfx) }

// IsBrowser reports whether f is one of the browser engine families.
func (f Family) IsBrowser() bool {
	return f == FamilyChromium || f == FamilyFirefox || f == FamilySafari
}

// Lib returns the library name of an automation family ("go", "python", ...).
func (f Family) Lib() string { return strings.TrimPrefix(string(f), automationPfx) }

// Classification is the result of ProfileDB.Classify.
type Classification struct {
	Family     Family
	Profile    string  // profile ID, "" for unknown
	Confidence float64 // [0,1]
	JA4Exact   bool    // matched an exact JA4 entry
}

// Hex16 is a uint16 encoded in JSON as a hex string ("c02b").
type Hex16 uint16

// UnmarshalJSON implements json.Unmarshaler.
func (h *Hex16) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(s), "0x"), 16, 16)
	if err != nil {
		return fmt.Errorf("bad hex16 %q: %w", s, err)
	}
	*h = Hex16(v)
	return nil
}

// Match is a conjunction of structural conditions. Unset fields are ignored.
// Cipher/extension lists are compared after GREASE removal.
type Match struct {
	Grease             *bool   `json:"grease,omitempty"`
	TLS13              *bool   `json:"tls13,omitempty"`
	ALPS               *bool   `json:"alps,omitempty"`
	ECH                *bool   `json:"ech,omitempty"`
	RecordSizeLimit    *bool   `json:"record_size_limit,omitempty"`
	DelegatedCreds     *bool   `json:"delegated_credentials,omitempty"`
	PostQuantum        *bool   `json:"post_quantum,omitempty"`
	CipherPrefix       []Hex16 `json:"cipher_prefix,omitempty"`
	CipherHas          []Hex16 `json:"cipher_has,omitempty"`
	CipherAbsent       []Hex16 `json:"cipher_absent,omitempty"`
	CipherMin          int     `json:"cipher_min,omitempty"`
	CipherMax          int     `json:"cipher_max,omitempty"`
	GroupsPrefix       []Hex16 `json:"groups_prefix,omitempty"`
	ExtPresent         []Hex16 `json:"ext_present,omitempty"`
	ExtAbsent          []Hex16 `json:"ext_absent,omitempty"`
	CompressCertHas    []Hex16 `json:"compress_cert_has,omitempty"`
	CompressCertAbsent []Hex16 `json:"compress_cert_absent,omitempty"`
}

// ProfileSpec is one entry of the profile JSON file.
type ProfileSpec struct {
	ID          string   `json:"id"`
	Family      Family   `json:"family"`
	Confidence  float64  `json:"confidence"`
	Description string   `json:"description,omitempty"`
	JA4         []string `json:"ja4,omitempty"`
	Match       *Match   `json:"match,omitempty"`
}

type profileFile struct {
	Version  int           `json:"version"`
	Profiles []ProfileSpec `json:"profiles"`
}

//go:embed profiles.json
var embeddedProfiles []byte

// ProfileDB classifies ClientHellos into TLS stack families.
type ProfileDB struct {
	profiles []ProfileSpec
	score    []int // constraint count per profile (tie-break)
	ja4      map[string]int
}

// DefaultProfileFileName is the override file looked up in AB_DATA_DIR.
const DefaultProfileFileName = "tls_profiles.json"

// NewProfileDB returns the DB built from the embedded profiles.
func NewProfileDB() *ProfileDB {
	db, err := ParseProfiles(embeddedProfiles)
	if err != nil {
		panic("tlsfp: embedded profiles invalid: " + err.Error()) // guarded by tests
	}
	return db
}

// LoadProfileDB loads dataDir/tls_profiles.json when dataDir is non-empty and
// the file exists; otherwise (or when the file is absent) the embedded
// profiles are used. A present-but-invalid file is an error.
func LoadProfileDB(dataDir string) (*ProfileDB, error) {
	if dataDir == "" {
		return NewProfileDB(), nil
	}
	b, err := os.ReadFile(filepath.Join(dataDir, DefaultProfileFileName))
	if errors.Is(err, os.ErrNotExist) {
		return NewProfileDB(), nil
	}
	if err != nil {
		return nil, err
	}
	return ParseProfiles(b)
}

// ParseProfiles builds a ProfileDB from JSON.
func ParseProfiles(b []byte) (*ProfileDB, error) {
	var pf profileFile
	if err := json.Unmarshal(b, &pf); err != nil {
		return nil, fmt.Errorf("tlsfp: profiles: %w", err)
	}
	db := &ProfileDB{profiles: pf.Profiles, score: make([]int, len(pf.Profiles)), ja4: make(map[string]int)}
	ids := map[string]bool{}
	for i, p := range pf.Profiles {
		if p.ID == "" || p.Family == "" || p.Confidence <= 0 || p.Confidence > 1 {
			return nil, fmt.Errorf("tlsfp: profile %d (%q): id, family and confidence in (0,1] required", i, p.ID)
		}
		if ids[p.ID] {
			return nil, fmt.Errorf("tlsfp: duplicate profile id %q", p.ID)
		}
		ids[p.ID] = true
		if p.Match == nil && len(p.JA4) == 0 {
			return nil, fmt.Errorf("tlsfp: profile %q has neither match nor ja4", p.ID)
		}
		for _, j := range p.JA4 {
			if _, dup := db.ja4[j]; !dup {
				db.ja4[j] = i
			}
		}
		db.score[i] = p.Match.constraints()
	}
	return db, nil
}

// Profiles returns the loaded profile specs (read-only).
func (db *ProfileDB) Profiles() []ProfileSpec { return db.profiles }

func (m *Match) constraints() int {
	if m == nil {
		return 0
	}
	n := len(m.CipherPrefix) + len(m.CipherHas) + len(m.CipherAbsent) + len(m.GroupsPrefix) +
		len(m.ExtPresent) + len(m.ExtAbsent) + len(m.CompressCertHas) + len(m.CompressCertAbsent)
	for _, p := range []*bool{m.Grease, m.TLS13, m.ALPS, m.ECH, m.RecordSizeLimit, m.DelegatedCreds, m.PostQuantum} {
		if p != nil {
			n++
		}
	}
	if m.CipherMin > 0 {
		n++
	}
	if m.CipherMax > 0 {
		n++
	}
	return n
}

// Traits are the structural features derived from a ClientHello.
type Traits struct {
	Grease          bool
	TLS13           bool
	ALPS            bool
	ECH             bool
	RecordSizeLimit bool
	DelegatedCreds  bool
	PostQuantum     bool
	Ciphers         []uint16 // GREASE removed, wire order
	Groups          []uint16 // GREASE removed
}

func isPQGroup(g uint16) bool {
	switch g {
	case 0x6399, 0x11eb, 0x11ec, 0x11ed, 0x4588, 0x0639: // Kyber/ML-KEM hybrids
		return true
	}
	return false
}

// ComputeTraits extracts classification traits from ch.
func ComputeTraits(ch *ClientHello) Traits {
	t := Traits{
		ALPS:            ch.ALPSCodepoint != 0,
		ECH:             ch.ECHType >= 0,
		RecordSizeLimit: ch.RecordSizeLimit != 0,
		DelegatedCreds:  len(ch.DelegatedCredentials) > 0,
	}
	t.Ciphers = make([]uint16, 0, len(ch.CipherSuites))
	for _, c := range ch.CipherSuites {
		if IsGREASE(c) {
			t.Grease = true
		} else {
			t.Ciphers = append(t.Ciphers, c)
		}
	}
	for _, e := range ch.Extensions {
		if IsGREASE(e.Type) {
			t.Grease = true
		}
	}
	t.Groups = make([]uint16, 0, len(ch.SupportedGroups))
	for _, g := range ch.SupportedGroups {
		if IsGREASE(g) {
			t.Grease = true
			continue
		}
		t.Groups = append(t.Groups, g)
		if isPQGroup(g) {
			t.PostQuantum = true
		}
	}
	for _, v := range ch.SupportedVersions {
		if IsGREASE(v) {
			t.Grease = true
		}
		if v == 0x0304 {
			t.TLS13 = true
		}
	}
	return t
}

func tri(want *bool, got bool) bool { return want == nil || *want == got }

func hasU16(list []uint16, v Hex16) bool {
	for _, x := range list {
		if x == uint16(v) {
			return true
		}
	}
	return false
}

func (m *Match) matches(ch *ClientHello, t *Traits) bool {
	if m == nil {
		return false
	}
	if !tri(m.Grease, t.Grease) || !tri(m.TLS13, t.TLS13) || !tri(m.ALPS, t.ALPS) || !tri(m.ECH, t.ECH) ||
		!tri(m.RecordSizeLimit, t.RecordSizeLimit) || !tri(m.DelegatedCreds, t.DelegatedCreds) ||
		!tri(m.PostQuantum, t.PostQuantum) {
		return false
	}
	if m.CipherMin > 0 && len(t.Ciphers) < m.CipherMin || m.CipherMax > 0 && len(t.Ciphers) > m.CipherMax {
		return false
	}
	if len(t.Ciphers) < len(m.CipherPrefix) || len(t.Groups) < len(m.GroupsPrefix) {
		return false
	}
	for i, c := range m.CipherPrefix {
		if t.Ciphers[i] != uint16(c) {
			return false
		}
	}
	for i, g := range m.GroupsPrefix {
		if t.Groups[i] != uint16(g) {
			return false
		}
	}
	for _, c := range m.CipherHas {
		if !hasU16(t.Ciphers, c) {
			return false
		}
	}
	for _, c := range m.CipherAbsent {
		if hasU16(t.Ciphers, c) {
			return false
		}
	}
	for _, e := range m.ExtPresent {
		if !ch.Has(uint16(e)) {
			return false
		}
	}
	for _, e := range m.ExtAbsent {
		if ch.Has(uint16(e)) {
			return false
		}
	}
	for _, c := range m.CompressCertHas {
		if !hasU16(ch.CompressCert, c) {
			return false
		}
	}
	for _, c := range m.CompressCertAbsent {
		if hasU16(ch.CompressCert, c) {
			return false
		}
	}
	return true
}

// ja4Confidence is the confidence of an exact JA4 hit.
const ja4Confidence = 0.98

// Classify returns the best profile for ch. An exact JA4 entry wins over
// structural matches; otherwise the highest-confidence matching profile wins
// (ties: more constraints). No match returns FamilyUnknown with confidence 0.
func (db *ProfileDB) Classify(ch *ClientHello) Classification {
	if db == nil || ch == nil {
		return Classification{Family: FamilyUnknown}
	}
	if len(db.ja4) > 0 {
		if i, ok := db.ja4[JA4(ch, 't')]; ok {
			p := &db.profiles[i]
			return Classification{Family: p.Family, Profile: p.ID, Confidence: ja4Confidence, JA4Exact: true}
		}
	}
	t := ComputeTraits(ch)
	best := -1
	for i := range db.profiles {
		p := &db.profiles[i]
		if !p.Match.matches(ch, &t) {
			continue
		}
		if best < 0 || p.Confidence > db.profiles[best].Confidence ||
			p.Confidence == db.profiles[best].Confidence && db.score[i] > db.score[best] {
			best = i
		}
	}
	if best < 0 {
		return Classification{Family: FamilyUnknown}
	}
	p := &db.profiles[best]
	return Classification{Family: p.Family, Profile: p.ID, Confidence: p.Confidence}
}
