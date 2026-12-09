package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"antibot/edge/internal/variant"
)

// sensorBundle is a loaded sensor build (architecture 15.12).
type sensorBundle struct {
	buildID string
	sri     string
	etag    string // strong ETag, quoted
	js      []byte
	modTime time.Time
	size    int64
	ch      *challengeBundle // nil when the manifest has no challenge entry (v1)
	beacon  *beaconBundle    // nil when the manifest has no beacon entry
	// vars are the polymorphic variants of manifest v2 (nil = single bundle, M2 behaviour); varIDs lists their ids for uniform picks.
	vars   map[int]*variantBundle
	varIDs []int
	// varsPromised is the number of variants the manifest lists; len(vars) < varsPromised means the edge lost
	// polymorphism (unreadable variant files, fail-open to the single bundle). Exposed as ab_sensor_variants_loaded / _promised.
	varsPromised int
}

// variantBundle is one served variant script plus its server-only validator.
type variantBundle struct {
	js   []byte
	sri  string
	etag string
	v    *variant.Variant
}

// challengeBundle is the challenge script + PoW worker of manifest v2 (architecture 16.3).
type challengeBundle struct {
	js, worker       []byte
	sri, workerSRI   string
	etag, workerETag string
}

// beaconBundle is the landing-page beacon script of manifest v2 (architecture 16.6), served at /__ab/b.js.
type beaconBundle struct {
	js   []byte
	sri  string
	etag string
}

// manifest mirrors sensor/dist/manifest.json.
type manifest struct {
	BuildID       string `json:"buildId"`
	File          string `json:"file"`
	SRI           string `json:"sri"`
	SchemaVersion int    `json:"schemaVersion"`
	Variants      []struct {
		ID   int    `json:"id"`
		File string `json:"file"`
		SRI  string `json:"sri"`
	} `json:"variants,omitempty"`
	Beacon *struct {
		File string `json:"file"`
		SRI  string `json:"sri"`
	} `json:"beacon,omitempty"`
	Challenge *struct {
		File      string `json:"file"`
		SRI       string `json:"sri"`
		Worker    string `json:"worker"`
		WorkerSRI string `json:"workerSri"`
	} `json:"challenge,omitempty"`
}

var (
	buildIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	sriRe     = regexp.MustCompile(`^sha(256|384|512)-[A-Za-z0-9+/=]{20,200}$`)
)

// bundleStore loads the sensor bundle from AB_SENSOR_DIR and re-checks the
// manifest at most every recheck interval, so a rebuilt bundle is picked up
// without a restart and a missing one (placeholder workspace) costs one stat
// per interval. An absent bundle means the edge runs in degraded M1 mode.
type bundleStore struct {
	dir     string
	log     *slog.Logger
	recheck time.Duration

	cur       atomic.Pointer[sensorBundle]
	nextCheck atomic.Int64 // unix nanos
	mu        sync.Mutex
	warned    string
}

func newBundleStore(dir string, log *slog.Logger) *bundleStore {
	b := &bundleStore{dir: dir, log: log, recheck: 5 * time.Second}
	b.reload()
	return b
}

// variantCounts returns (loaded, promised) variants of the active bundle; (0, 0) without a bundle or without variants in the manifest.
func (b *bundleStore) variantCounts() (loaded, promised int) {
	if b == nil {
		return 0, 0
	}
	cur := b.cur.Load()
	if cur == nil {
		return 0, 0
	}
	return len(cur.vars), cur.varsPromised
}

// current returns the active bundle or nil when none is available.
func (b *bundleStore) current() *sensorBundle {
	if b == nil || b.dir == "" {
		return nil
	}
	now := time.Now().UnixNano()
	if next := b.nextCheck.Load(); now >= next && b.nextCheck.CompareAndSwap(next, now+int64(b.recheck)) {
		b.reload()
	}
	return b.cur.Load()
}

func (b *bundleStore) warnOnce(msg string, err error) {
	key := msg
	if err != nil {
		key += err.Error()
	}
	if b.warned == key {
		return
	}
	b.warned = key
	if err != nil {
		b.log.Warn(msg, "err", err.Error())
	} else {
		b.log.Warn(msg)
	}
}

func (b *bundleStore) reload() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.nextCheck.Store(time.Now().Add(b.recheck).UnixNano())
	mpath := filepath.Join(b.dir, "manifest.json")
	st, err := os.Stat(mpath)
	if err != nil {
		if b.cur.Load() == nil {
			b.warnOnce("sensor bundle not found: serving the M1 token page (degraded)", nil)
		}
		return
	}
	if cur := b.cur.Load(); cur != nil && cur.modTime.Equal(st.ModTime()) && cur.size == st.Size() {
		return
	}
	raw, err := os.ReadFile(mpath)
	if err != nil {
		b.warnOnce("sensor manifest unreadable", err)
		return
	}
	var m manifest
	if err := json.Unmarshal(raw, &m); err != nil || !buildIDRe.MatchString(m.BuildID) || m.File == "" || !sriRe.MatchString(m.SRI) {
		b.warnOnce("sensor manifest invalid", err)
		return
	}
	file := filepath.Base(m.File) // never leave the bundle dir
	js, err := os.ReadFile(filepath.Join(b.dir, file))
	if err != nil || len(js) == 0 || len(js) > 4<<20 {
		b.warnOnce("sensor script unreadable", err)
		return
	}
	sum := sha256.Sum256(js)
	nb := &sensorBundle{
		buildID: m.BuildID, sri: m.SRI, js: js, modTime: st.ModTime(), size: st.Size(),
		etag: `"` + hex.EncodeToString(sum[:16]) + `"`,
	}
	if bc := m.Beacon; bc != nil && bc.File != "" && sriRe.MatchString(bc.SRI) {
		if bj, e := os.ReadFile(filepath.Join(b.dir, filepath.Base(bc.File))); e == nil && len(bj) > 0 && len(bj) <= 1<<20 {
			s := sha256.Sum256(bj)
			nb.beacon = &beaconBundle{js: bj, sri: bc.SRI, etag: `"` + hex.EncodeToString(s[:16]) + `"`}
		} else {
			b.log.Warn("beacon script unreadable: /__ab/b.js disabled")
		}
	}
	if c := m.Challenge; c != nil && c.File != "" && c.Worker != "" && sriRe.MatchString(c.SRI) && sriRe.MatchString(c.WorkerSRI) {
		cj, e1 := os.ReadFile(filepath.Join(b.dir, filepath.Base(c.File)))
		cw, e2 := os.ReadFile(filepath.Join(b.dir, filepath.Base(c.Worker)))
		if e1 == nil && e2 == nil && len(cj) > 0 && len(cw) > 0 && len(cj) <= 4<<20 && len(cw) <= 4<<20 {
			s1, s2 := sha256.Sum256(cj), sha256.Sum256(cw)
			nb.ch = &challengeBundle{js: cj, worker: cw, sri: c.SRI, workerSRI: c.WorkerSRI,
				etag: `"` + hex.EncodeToString(s1[:16]) + `"`, workerETag: `"` + hex.EncodeToString(s2[:16]) + `"`}
		} else {
			b.log.Warn("challenge bundle unreadable: PoW pages disabled (fail-open)")
		}
	}
	nb.varsPromised = len(m.Variants)
	if len(m.Variants) > 0 {
		if err := b.loadVariants(nb, &m); err != nil {
			// The manifest promised variants the edge cannot validate: serve the plain bundle (fail-open, M2 behaviour).
			b.log.Warn("sensor variants unusable: serving the single bundle", "err", err.Error())
			nb.vars, nb.varIDs = nil, nil
		}
	}
	b.cur.Store(nb)
	b.warned = ""
	b.log.Info("sensor bundle loaded", "build", nb.buildID, "bytes", len(js))
}

// etagMatches implements If-None-Match for a strong ETag.
func etagMatches(header, etag string) bool {
	if header == "" {
		return false
	}
	if strings.TrimSpace(header) == "*" {
		return true
	}
	for _, p := range strings.Split(header, ",") {
		p = strings.TrimSpace(p)
		p = strings.TrimPrefix(p, "W/")
		if p == etag {
			return true
		}
	}
	return false
}

// loadVariants reads every variant script and its server-only variants/<id>.json. Files are taken only from the manifest (base names), so
// nothing outside the manifest is ever served; any failure rejects the whole set.
func (b *bundleStore) loadVariants(nb *sensorBundle, m *manifest) error {
	if len(m.Variants) > 4096 {
		return errors.New("too many variants")
	}
	ids := make([]int, 0, len(m.Variants))
	for _, mv := range m.Variants {
		if mv.ID < 0 || mv.ID > 4095 || !sriRe.MatchString(mv.SRI) {
			return errors.New("bad variant entry")
		}
		ids = append(ids, mv.ID)
	}
	vs, err := variant.Load(b.dir, ids)
	if err != nil {
		return err
	}
	nb.vars = make(map[int]*variantBundle, len(ids))
	for _, mv := range m.Variants {
		js, err := os.ReadFile(filepath.Join(b.dir, filepath.Base(mv.File)))
		if err != nil || len(js) == 0 || len(js) > 4<<20 {
			return errors.New("variant script unreadable")
		}
		sum := sha256.Sum256(js)
		nb.vars[mv.ID] = &variantBundle{js: js, sri: mv.SRI, etag: `"` + hex.EncodeToString(sum[:16]) + `"`, v: vs[mv.ID]}
	}
	nb.varIDs = ids
	return nil
}
