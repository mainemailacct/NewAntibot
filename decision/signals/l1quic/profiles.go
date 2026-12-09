package l1quic

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

//go:embed profiles.json
var embeddedProfiles []byte

// DefaultProfileFileName is the optional override read from AB_DATA_DIR.
const DefaultProfileFileName = "quic-profiles.json"

// Kinds of profile.
const (
	KindBrowser = "browser"
	KindLibrary = "library"
)

// Profile is one known QUIC client. A client matches when its ja4q (sections b+c)
// or its qtp equals one of the listed values.
type Profile struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Kind   string `json:"kind"`   // browser | library
	Family string `json:"family"` // chromium | firefox | safari for browsers; the library name otherwise
	// JA4Q lists JA4 values; only sections b (ciphers) and c (extensions + signature algorithms) are compared,
	// because section a changes with SNI presence and extension count.
	JA4Q []string `json:"ja4q"`
	// QTP lists qtp values: the full string, or just its 12-hex hash prefix.
	QTP     []string `json:"qtp"`
	Version string   `json:"version"`
	// Source documents where the entry comes from (captured client + version + how).
	Source string `json:"source"`
}

type profileFile struct {
	Version  int       `json:"version"`
	Profiles []Profile `json:"profiles"`
}

// ProfileDB is an immutable set of QUIC client profiles.
type ProfileDB struct {
	profiles []Profile
	bc       []map[string]bool // per profile: normalised ja4q b_c keys
	qtp      []map[string]bool // per profile: qtp strings and hash prefixes
}

// NewProfileDB returns the embedded profiles.
func NewProfileDB() *ProfileDB {
	db, err := ParseProfiles(embeddedProfiles)
	if err != nil {
		panic("l1quic: embedded profiles invalid: " + err.Error())
	}
	return db
}

// LoadProfileDB reads dataDir/quic-profiles.json when present, else returns the embedded profiles.
func LoadProfileDB(dataDir string) (*ProfileDB, error) {
	if dataDir != "" {
		b, err := os.ReadFile(filepath.Join(dataDir, DefaultProfileFileName))
		if err == nil {
			return ParseProfiles(b)
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	return NewProfileDB(), nil
}

// ParseProfiles parses and validates a profile file.
func ParseProfiles(b []byte) (*ProfileDB, error) {
	var f profileFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	if f.Version != 1 {
		return nil, fmt.Errorf("l1quic: unsupported profile file version %d", f.Version)
	}
	db := &ProfileDB{profiles: f.Profiles}
	seen := map[string]bool{}
	for i := range f.Profiles {
		p := &f.Profiles[i]
		if p.ID == "" || seen[p.ID] {
			return nil, fmt.Errorf("l1quic: profile %d: missing or duplicate id %q", i, p.ID)
		}
		seen[p.ID] = true
		if p.Kind != KindBrowser && p.Kind != KindLibrary {
			return nil, fmt.Errorf("l1quic: profile %s: kind must be browser or library", p.ID)
		}
		if p.Family == "" || p.Source == "" || (len(p.JA4Q) == 0 && len(p.QTP) == 0) {
			return nil, fmt.Errorf("l1quic: profile %s: family, source and a fingerprint are required", p.ID)
		}
		bc, q := map[string]bool{}, map[string]bool{}
		for _, j := range p.JA4Q {
			k := ja4qKey(j)
			if k == "" {
				return nil, fmt.Errorf("l1quic: profile %s: bad ja4q %q", p.ID, j)
			}
			bc[k] = true
		}
		for _, v := range p.QTP {
			q[v] = true
		}
		db.bc = append(db.bc, bc)
		db.qtp = append(db.qtp, q)
	}
	return db, nil
}

// Profiles returns the profiles (read-only).
func (db *ProfileDB) Profiles() []Profile { return db.profiles }

// ja4qKey reduces a JA4 value to its b_c sections ("" when malformed).
func ja4qKey(ja4 string) string {
	parts := strings.Split(ja4, "_")
	if len(parts) != 3 {
		return ""
	}
	return parts[1] + "_" + parts[2]
}

func (db *ProfileDB) matches(i int, key, qtp string) (ja, qt bool) {
	if key != "" && db.bc[i][key] {
		ja = true
	}
	if qtp != "" {
		if db.qtp[i][qtp] {
			qt = true
		} else if j := strings.IndexByte(qtp, '_'); j > 0 && db.qtp[i][qtp[:j]] {
			qt = true
		}
	}
	return ja, qt
}

// Match is the classification of one fingerprint pair.
type Match struct {
	Library     *Profile // best library match, nil if none
	LibraryBoth bool     // the library matched on both ja4q and qtp
	Browser     *Profile // best browser match, nil if none
}

// Match classifies a (ja4q, qtp) pair.
func (db *ProfileDB) Match(ja4q, qtp string) Match {
	key := ja4qKey(ja4q)
	var m Match
	bestLib, bestBr := 0, 0
	for i := range db.profiles {
		ja, qt := db.matches(i, key, qtp)
		score := 0
		if ja {
			score++
		}
		if qt {
			score++
		}
		if score == 0 {
			continue
		}
		p := &db.profiles[i]
		switch p.Kind {
		case KindLibrary:
			if score > bestLib {
				bestLib, m.Library, m.LibraryBoth = score, p, score == 2
			}
		case KindBrowser:
			if score > bestBr {
				bestBr, m.Browser = score, p
			}
		}
	}
	return m
}

// HasBrowserFamily reports whether any browser profile of family exists.
func (db *ProfileDB) HasBrowserFamily(family string) bool {
	for i := range db.profiles {
		if db.profiles[i].Kind == KindBrowser && db.profiles[i].Family == family {
			return true
		}
	}
	return false
}

// MatchesFamily reports whether (ja4q, qtp) matches any browser profile of family.
func (db *ProfileDB) MatchesFamily(family, ja4q, qtp string) bool {
	key := ja4qKey(ja4q)
	for i := range db.profiles {
		if db.profiles[i].Kind != KindBrowser || db.profiles[i].Family != family {
			continue
		}
		if ja, qt := db.matches(i, key, qtp); ja || qt {
			return true
		}
	}
	return false
}
