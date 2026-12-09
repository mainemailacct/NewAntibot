package h2fp

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"antibot/decision/signal"
)

//go:embed profiles.json
var embeddedProfiles []byte

// ProfilesFile is the file name looked up inside AB_DATA_DIR to override the
// embedded profiles.
const ProfilesFile = "h2fp_profiles.json"

// Protocol keys for Profile.Orders.
const (
	ProtoH2 = "h2"
	ProtoH1 = "h1"
)

// Match quality of an observed Akamai fingerprint against a Profile.
type Match int

// Match levels, best first.
const (
	// MatchExact: identical to one of the profile's fingerprints.
	MatchExact Match = iota
	// MatchLayout: same SETTINGS ids in the same order and same pseudo-header
	// order, only values (window sizes...) differ - typical of a browser update.
	MatchLayout
	// MatchPseudo: only the pseudo-header order agrees.
	MatchPseudo
	// MatchNone: nothing agrees.
	MatchNone
)

// Profile describes one browser family's expected HTTP/2 framing and
// navigation-request header order.
type Profile struct {
	Name        string              `json:"-"`
	Description string              `json:"description"`
	Extends     string              `json:"extends,omitempty"`
	Akamai      []string            `json:"akamai"`
	Orders      map[string][]string `json:"orders"`
	// OrderConfidence in (0,1] scales how much an order violation is trusted
	// (documented-only profiles are < 1).
	OrderConfidence float64  `json:"order_confidence"`
	Sources         []string `json:"sources"`

	akamaiSet map[string]struct{}
	layouts   map[string]struct{} // "ids|pseudo"
	pseudos   map[string]struct{}
	orderIdx  map[string]map[string]int
}

// ProfileDB holds all family profiles.
type ProfileDB struct {
	Version  int                 `json:"version"`
	Families map[string]*Profile `json:"families"`
}

// DefaultProfileDB returns the profiles embedded in the binary.
func DefaultProfileDB() (*ProfileDB, error) { return parseProfiles(embeddedProfiles) }

// LoadProfileDB returns the profiles from <dataDir>/h2fp_profiles.json when
// that file exists (dataDir is typically AB_DATA_DIR), else the embedded set.
// An empty dataDir yields the embedded set.
func LoadProfileDB(dataDir string) (*ProfileDB, error) {
	if dataDir != "" {
		b, err := os.ReadFile(filepath.Join(dataDir, ProfilesFile))
		switch {
		case err == nil:
			return parseProfiles(b)
		case !errors.Is(err, os.ErrNotExist):
			return nil, fmt.Errorf("h2fp: read profiles: %w", err)
		}
	}
	return DefaultProfileDB()
}

// MustDefaultProfileDB is DefaultProfileDB that panics; the embedded file is
// validated by tests so this is safe for wiring code and tests.
func MustDefaultProfileDB() *ProfileDB {
	db, err := DefaultProfileDB()
	if err != nil {
		panic(err)
	}
	return db
}

func parseProfiles(b []byte) (*ProfileDB, error) {
	var db ProfileDB
	if err := json.Unmarshal(b, &db); err != nil {
		return nil, fmt.Errorf("h2fp: parse profiles: %w", err)
	}
	if len(db.Families) == 0 {
		return nil, errors.New("h2fp: no families in profiles")
	}
	for name, p := range db.Families {
		if p == nil {
			return nil, fmt.Errorf("h2fp: family %q is null", name)
		}
		p.Name = name
	}
	for name, p := range db.Families {
		if p.Extends != "" {
			base, ok := db.Families[p.Extends]
			if !ok || base.Extends != "" {
				return nil, fmt.Errorf("h2fp: family %q extends unknown or non-root %q", name, p.Extends)
			}
			if len(p.Akamai) == 0 {
				p.Akamai = base.Akamai
			}
			if len(p.Orders) == 0 {
				p.Orders = base.Orders
			}
			if p.OrderConfidence == 0 {
				p.OrderConfidence = base.OrderConfidence
			}
		}
		if p.OrderConfidence <= 0 || p.OrderConfidence > 1 {
			return nil, fmt.Errorf("h2fp: family %q has invalid order_confidence", name)
		}
		if err := p.index(); err != nil {
			return nil, fmt.Errorf("h2fp: family %q: %w", name, err)
		}
	}
	return &db, nil
}

func (p *Profile) index() error {
	p.akamaiSet = make(map[string]struct{}, len(p.Akamai))
	p.layouts = map[string]struct{}{}
	p.pseudos = map[string]struct{}{}
	for _, fp := range p.Akamai {
		parts := strings.Split(fp, "|")
		if len(parts) != 4 {
			return fmt.Errorf("bad akamai fingerprint %q", fp)
		}
		p.akamaiSet[fp] = struct{}{}
		p.layouts[layoutKey(fp)] = struct{}{}
		p.pseudos[parts[3]] = struct{}{}
	}
	p.orderIdx = make(map[string]map[string]int, len(p.Orders))
	for proto, names := range p.Orders {
		m := make(map[string]int, len(names))
		for i, n := range names {
			m[n] = i
		}
		p.orderIdx[proto] = m
	}
	return nil
}

// layoutKey is "id,id,id|pseudo" of an Akamai fingerprint (values dropped).
func layoutKey(fp string) string {
	parts := strings.Split(fp, "|")
	if len(parts) != 4 {
		return ""
	}
	var ids []string
	for _, kv := range strings.Split(parts[0], ";") {
		if i := strings.IndexByte(kv, ':'); i > 0 {
			ids = append(ids, kv[:i])
		}
	}
	return strings.Join(ids, ",") + "|" + parts[3]
}

// Profile returns the named family profile.
func (db *ProfileDB) Profile(name string) (*Profile, bool) {
	if db == nil {
		return nil, false
	}
	p, ok := db.Families[name]
	return p, ok
}

// Names returns the sorted family names.
func (db *ProfileDB) Names() []string {
	out := make([]string, 0, len(db.Families))
	for n := range db.Families {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// MatchAkamai reports how well fp (from Akamai) matches the profile.
func (p *Profile) MatchAkamai(fp string) Match {
	if _, ok := p.akamaiSet[fp]; ok {
		return MatchExact
	}
	if i := strings.LastIndexByte(fp, '|'); i >= 0 {
		if _, ok := p.pseudos[fp[i+1:]]; !ok {
			return MatchNone
		}
		if _, ok := p.layouts[layoutKey(fp)]; ok {
			return MatchLayout
		}
		return MatchPseudo
	}
	return MatchNone
}

// OrderResult is the outcome of CheckOrder.
type OrderResult struct {
	// Known is the number of observed headers that the profile has an
	// opinion about; the check is only conclusive with enough of them.
	Known int
	// Violations counts known headers that appear before a header the profile
	// expects earlier.
	Violations int
}

// MinKnownHeaders is the minimum number of profile-known headers needed for a
// header-order verdict.
const MinKnownHeaders = 4

// Conclusive reports whether enough headers were seen to judge.
func (r OrderResult) Conclusive() bool { return r.Known >= MinKnownHeaders }

// Mismatch reports a conclusive relative-order violation.
func (r OrderResult) Mismatch() bool { return r.Conclusive() && r.Violations > 0 }

// RedirectSuffix marks the alternative order a Chromium request has when it is a redirect hop of the same navigation:
// the low-entropy client hints (sec-ch-ua*) are appended after sec-fetch-dest instead of leading the header block
// (captured on Edge 157 and Chrome 157, T-027b). A profile lists it as orders["h2"+RedirectSuffix].
const RedirectSuffix = "_redirect"

// CheckOrderVariants is CheckOrder against the profile's primary order for proto and its redirect-hop variant
// (proto + RedirectSuffix); the result with the fewest violations is returned, so a request that matches either
// legitimate order is not a mismatch.
func (p *Profile) CheckOrderVariants(proto string, headers []signal.Header) OrderResult {
	res := p.CheckOrder(proto, headers)
	if res.Violations == 0 || len(p.orderIdx[proto+RedirectSuffix]) == 0 {
		return res
	}
	if alt := p.CheckOrder(proto+RedirectSuffix, headers); alt.Violations < res.Violations {
		return alt
	}
	return res
}

// HasOrder reports whether the profile has an expected order for proto
// (ProtoH2 / ProtoH1).
func (p *Profile) HasOrder(proto string) bool { return len(p.orderIdx[proto]) > 0 }

// CheckOrder compares the relative order of the observed headers with the
// profile's expected order for proto. It is subsequence based: headers the
// profile does not list, and listed headers that are absent, are ignored.
// Pseudo-headers and x-ab-test-* are skipped. It does not allocate.
func (p *Profile) CheckOrder(proto string, headers []signal.Header) OrderResult {
	idx := p.orderIdx[proto]
	var res OrderResult
	if len(idx) == 0 {
		return res
	}
	prev := -1
	var lower [48]byte
	for i := range headers {
		name := headers[i].Name
		if name == "" || name[0] == ':' || len(name) > len(lower) {
			continue
		}
		b := lower[:len(name)]
		for j := 0; j < len(name); j++ {
			c := name[j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			b[j] = c
		}
		pos, ok := idx[string(b)] // map lookup with []byte->string conversion does not allocate
		if !ok {
			continue
		}
		res.Known++
		if pos < prev {
			res.Violations++
		} else {
			prev = pos
		}
	}
	return res
}
