// Package registry loads, verifies and hot-swaps the active ML model (architecture 16.5).
//
// The registry reads the Redis STRING ab:model:active (contract.ModelRegistry), loads
// <dir>/<version>/model.json, verifies its SHA-256 and swaps the new model in atomically. A model that
// is missing, unparsable or whose hash differs is refused and the previous model stays active (the
// OnError hook is the place to count ab_model_load_errors_total). Reloads are triggered by a
// {"type":"model.changed"} message on ab:config:events and by a periodic resync.
//
// Registry implements engine.VersionedModel (so it can be set as engine.Config.Model once) and
// ModeFor(orgID) resolves the per-org engine.ModelMode.
package registry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"

	"antibot/decision/engine"
	"antibot/decision/model"
	"antibot/internal/contract"
)

// DefaultResync is how often the registry re-reads ab:model:active without a notification.
const DefaultResync = 30 * time.Second

// maxModelBytes bounds the model file read into memory.
const maxModelBytes = 64 << 20

var versionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// ErrNoModel is returned by Predict when no model is loaded.
var ErrNoModel = errors.New("registry: no model loaded")

// Config configures a Registry.
type Config struct {
	Dir     string                // AB_MODEL_DIR
	Redis   redis.UniversalClient // may be nil: only LoadFile/Apply are usable
	Resync  time.Duration         // default DefaultResync; <0 disables the periodic resync
	Logger  *slog.Logger
	OnError func(err error)      // called on every refused/failed load (ab_model_load_errors_total)
	OnLoad  func(version string) // called after a successful swap of the model file
}

type state struct {
	m       *model.Model
	version string
	sha     string
	mode    engine.ModelMode
	all     bool // active for every org
	orgs    map[string]struct{}
}

// Registry holds the active model.
type Registry struct {
	cfg  Config
	cur  atomic.Pointer[state]
	errs atomic.Uint64
	log  *slog.Logger
}

// New creates a Registry; nothing is loaded until Reload / Run.
func New(cfg Config) *Registry {
	if cfg.Resync == 0 {
		cfg.Resync = DefaultResync
	}
	l := cfg.Logger
	if l == nil {
		l = slog.Default()
	}
	return &Registry{cfg: cfg, log: l}
}

// LoadErrors returns how many loads were refused or failed.
func (r *Registry) LoadErrors() uint64 { return r.errs.Load() }

// Version returns the active model version ("" when none).
func (r *Registry) Version() string {
	if s := r.cur.Load(); s != nil {
		return s.version
	}
	return ""
}

// Name implements engine.Model.
func (r *Registry) Name() string {
	if v := r.Version(); v != "" {
		return v
	}
	return "none"
}

// Predict implements engine.Model using the currently active model.
func (r *Registry) Predict(features map[string]float64) (float64, error) {
	z, _, err := r.PredictVersioned(features)
	return z, err
}

// PredictVersioned implements engine.VersionedModel: score and version come from the same snapshot.
func (r *Registry) PredictVersioned(features map[string]float64) (float64, string, error) {
	s := r.cur.Load()
	if s == nil {
		return 0, "", ErrNoModel
	}
	z, err := s.m.Predict(features)
	return z, s.version, err
}

// ModeFor resolves the model mode for an org: off without a model; shadow for everyone when the registry
// mode is shadow; when it is active, orgs in activeOrgs run active and the others shadow. An empty
// activeOrgs list (or "*") means every org.
func (r *Registry) ModeFor(orgID string) engine.ModelMode {
	s := r.cur.Load()
	if s == nil {
		return engine.ModelOff
	}
	if s.mode != engine.ModelActive {
		return engine.ModelShadow
	}
	if s.all {
		return engine.ModelActive
	}
	if _, ok := s.orgs[orgID]; ok {
		return engine.ModelActive
	}
	return engine.ModelShadow
}

func (r *Registry) fail(err error) error {
	r.errs.Add(1)
	if r.cfg.OnError != nil {
		r.cfg.OnError(err)
	}
	r.log.Warn("model load refused", "err", err.Error())
	return err
}

// Reload reads ab:model:active and applies it. A missing key clears the model (deactivated); a Redis
// error or a bad model leaves the current model untouched.
func (r *Registry) Reload(ctx context.Context) error {
	if r.cfg.Redis == nil {
		return errors.New("registry: no redis client")
	}
	raw, err := r.cfg.Redis.Get(ctx, contract.ModelActiveKey).Bytes()
	if errors.Is(err, redis.Nil) {
		if r.cur.Swap(nil) != nil {
			r.log.Info("model deactivated")
		}
		return nil
	}
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err() // shutting down: not a load failure
		}
		return r.fail(fmt.Errorf("registry: read %s: %w", contract.ModelActiveKey, err))
	}
	return r.Apply(raw)
}

// Apply applies a ModelRegistry JSON document (the value of ab:model:active).
func (r *Registry) Apply(raw []byte) error {
	var a contract.ModelRegistry
	if err := json.Unmarshal(raw, &a); err != nil {
		return r.fail(fmt.Errorf("registry: bad %s json: %w", contract.ModelActiveKey, err))
	}
	if !versionRe.MatchString(a.Version) {
		return r.fail(fmt.Errorf("registry: invalid model version %q", a.Version))
	}
	var mode engine.ModelMode
	switch a.Mode {
	case contract.ModelRegistryShadow:
		mode = engine.ModelShadow
	case contract.ModelRegistryActive:
		mode = engine.ModelActive
	default:
		return r.fail(fmt.Errorf("registry: invalid mode %q", a.Mode))
	}
	want := strings.ToLower(strings.TrimSpace(a.SHA256))
	if len(want) != 64 {
		return r.fail(errors.New("registry: sha256 missing or malformed"))
	}
	st := &state{version: a.Version, sha: want, mode: mode, orgs: make(map[string]struct{}, len(a.ActiveOrgs))}
	for _, o := range a.ActiveOrgs {
		if o == "*" {
			st.all = true
		}
		st.orgs[o] = struct{}{}
	}
	st.all = st.all || len(a.ActiveOrgs) == 0
	path, err := r.modelPath(a)
	if err != nil {
		return r.fail(err)
	}
	if cur := r.cur.Load(); cur != nil && cur.version == a.Version && cur.sha == want {
		st.m = cur.m // same model file: only mode/orgs changed
		r.cur.Store(st)
		return nil
	}
	m, err := loadVerified(path, a.Version, want)
	if err != nil {
		return r.fail(err)
	}
	st.m = m
	r.cur.Store(st)
	r.log.Info("model loaded", "version", a.Version, "mode", a.Mode, "trees", m.NumTrees())
	if r.cfg.OnLoad != nil {
		r.cfg.OnLoad(a.Version)
	}
	return nil
}

// modelPath resolves the model file: a bare file name lives in <dir>/<version>/, anything with a path
// separator is relative to <dir>; the result must stay inside <dir>.
func (r *Registry) modelPath(a contract.ModelRegistry) (string, error) {
	if r.cfg.Dir == "" {
		return "", errors.New("registry: model dir not configured")
	}
	file := a.File
	if file == "" {
		file = "model.json"
	}
	if filepath.IsAbs(file) || strings.HasPrefix(file, "/") || strings.HasPrefix(file, "\\") || filepath.VolumeName(file) != "" || strings.Contains(file, "..") {
		return "", fmt.Errorf("registry: invalid model file %q", a.File)
	}
	rel := file
	if !strings.ContainsAny(file, `/\`) {
		rel = filepath.Join(a.Version, file)
	}
	root, err := filepath.Abs(r.cfg.Dir)
	if err != nil {
		return "", err
	}
	full := filepath.Join(root, filepath.FromSlash(rel))
	if !strings.HasPrefix(full, root+string(filepath.Separator)) {
		return "", fmt.Errorf("registry: model file %q escapes the model dir", a.File)
	}
	return full, nil
}

func loadVerified(path, version, wantSHA string) (*model.Model, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("registry: model file: %w", err)
	}
	if st.Size() > maxModelBytes {
		return nil, fmt.Errorf("registry: model file too large (%d bytes)", st.Size())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("registry: read model: %w", err)
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != wantSHA {
		return nil, fmt.Errorf("registry: sha256 mismatch for %s (got %s, registry says %s)", version, got, wantSHA)
	}
	m, err := model.Parse(data, version)
	if err != nil {
		return nil, fmt.Errorf("registry: parse %s: %w", version, err)
	}
	return m, nil
}

// Run does an initial Reload, then reloads on "model.changed" messages on ab:config:events and on every
// resync tick, until ctx is done. It blocks.
func (r *Registry) Run(ctx context.Context) {
	if r.cfg.Redis == nil {
		return
	}
	ps := r.cfg.Redis.Subscribe(ctx, contract.ConfigEventsChannel)
	defer ps.Close()
	ch := ps.Channel()
	_ = r.Reload(ctx)
	var tick <-chan time.Time
	if r.cfg.Resync > 0 {
		t := time.NewTicker(r.cfg.Resync)
		defer t.Stop()
		tick = t.C
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick:
			_ = r.Reload(ctx)
		case msg, ok := <-ch:
			if !ok {
				return
			}
			var ev contract.ConfigEvent
			if json.Unmarshal([]byte(msg.Payload), &ev) != nil || ev.Type != contract.ModelChangedEventType {
				continue
			}
			_ = r.Reload(ctx)
		}
	}
}

var _ engine.VersionedModel = (*Registry)(nil)
