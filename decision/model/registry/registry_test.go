package registry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"antibot/decision/engine"
	"antibot/internal/contract"
)

type env struct {
	mr  *miniredis.Miniredis
	rdb *redis.Client
	dir string
	raw []byte
	sha string
}

func setup(t *testing.T) *env {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	raw, err := os.ReadFile("../testdata/model.json")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return &env{mr: mr, rdb: rdb, dir: t.TempDir(), raw: raw, sha: hex.EncodeToString(sum[:])}
}

func (e *env) install(t *testing.T, version string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(e.dir, version), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.dir, version, "model.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func (e *env) activate(t *testing.T, a contract.ModelRegistry) {
	t.Helper()
	b, _ := json.Marshal(a)
	if err := e.rdb.Set(context.Background(), contract.ModelActiveKey, b, 0).Err(); err != nil {
		t.Fatal(err)
	}
}

func TestReloadAndModes(t *testing.T) {
	e := setup(t)
	e.install(t, "v1", e.raw)
	var loads atomic.Int32
	r := New(Config{Dir: e.dir, Redis: e.rdb, OnLoad: func(string) { loads.Add(1) }})
	ctx := context.Background()

	if err := r.Reload(ctx); err != nil || r.ModeFor("o1") != engine.ModelOff || r.Version() != "" {
		t.Fatalf("empty registry: %v mode=%q", err, r.ModeFor("o1"))
	}
	if _, err := r.Predict(nil); err == nil {
		t.Fatal("predict without model must fail")
	}

	e.activate(t, contract.ModelRegistry{Version: "v1", SHA256: e.sha, File: "model.json", Mode: "shadow"})
	if err := r.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	if r.Version() != "v1" || r.ModeFor("o1") != engine.ModelShadow || loads.Load() != 1 {
		t.Fatalf("v=%q mode=%q loads=%d", r.Version(), r.ModeFor("o1"), loads.Load())
	}
	if z, v, err := r.PredictVersioned(map[string]float64{"l3.auto.cdp": 1}); err != nil || v != "v1" || z == 0 {
		t.Fatalf("predict %v %q %v", z, v, err)
	}

	// active for listed orgs only; others stay shadow. Same file: no reload of the model.
	e.activate(t, contract.ModelRegistry{Version: "v1", SHA256: e.sha, File: "v1/model.json", Mode: "active", ActiveOrgs: []string{"o1"}})
	if err := r.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	if r.ModeFor("o1") != engine.ModelActive || r.ModeFor("o2") != engine.ModelShadow || loads.Load() != 1 {
		t.Fatalf("o1=%q o2=%q loads=%d", r.ModeFor("o1"), r.ModeFor("o2"), loads.Load())
	}
	// empty activeOrgs = every org
	e.activate(t, contract.ModelRegistry{Version: "v1", SHA256: e.sha, Mode: "active"})
	_ = r.Reload(ctx)
	if r.ModeFor("anything") != engine.ModelActive {
		t.Fatal("empty activeOrgs must mean all orgs")
	}
	// deactivation
	e.rdb.Del(ctx, contract.ModelActiveKey)
	_ = r.Reload(ctx)
	if r.ModeFor("o1") != engine.ModelOff || r.Version() != "" {
		t.Fatal("model must be cleared when the key is deleted")
	}
}

func TestBadModelKeepsOld(t *testing.T) {
	e := setup(t)
	e.install(t, "good", e.raw)
	e.install(t, "tampered", append([]byte(" "), e.raw...))
	e.install(t, "garbage", []byte("{not json"))
	var errCount atomic.Int32
	r := New(Config{Dir: e.dir, Redis: e.rdb, OnError: func(error) { errCount.Add(1) }})
	ctx := context.Background()
	e.activate(t, contract.ModelRegistry{Version: "good", SHA256: e.sha, Mode: "active"})
	if err := r.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	garbageSum := sha256.Sum256([]byte("{not json"))
	for name, a := range map[string]contract.ModelRegistry{
		"sha mismatch": {Version: "tampered", SHA256: e.sha, Mode: "active"},
		"unparsable":   {Version: "garbage", SHA256: hex.EncodeToString(garbageSum[:]), Mode: "active"},
		"missing file": {Version: "nope", SHA256: e.sha, Mode: "active"},
		"traversal":    {Version: "good", SHA256: e.sha, File: "../good/model.json", Mode: "active"},
		"absolute":     {Version: "good", SHA256: e.sha, File: "/etc/passwd", Mode: "active"},
		"bad version":  {Version: "../x", SHA256: e.sha, Mode: "active"},
		"bad mode":     {Version: "good", SHA256: e.sha, Mode: "turbo"},
		"no sha":       {Version: "good", Mode: "active"},
	} {
		before := errCount.Load()
		e.activate(t, a)
		if err := r.Reload(ctx); err == nil {
			t.Errorf("%s: expected an error", name)
		}
		if errCount.Load() != before+1 {
			t.Errorf("%s: OnError not called", name)
		}
		if r.Version() != "good" || r.ModeFor("o") != engine.ModelActive {
			t.Errorf("%s: old model must stay active (v=%q)", name, r.Version())
		}
	}
	if r.LoadErrors() != 8 {
		t.Fatalf("LoadErrors=%d", r.LoadErrors())
	}
	// invalid JSON in the key
	e.rdb.Set(ctx, contract.ModelActiveKey, "nonsense", 0)
	if err := r.Reload(ctx); err == nil || r.Version() != "good" {
		t.Fatal("bad registry json must be refused")
	}
}

func TestRunReloadsOnModelChanged(t *testing.T) {
	e := setup(t)
	e.install(t, "v1", e.raw)
	e.install(t, "v2", e.raw)
	r := New(Config{Dir: e.dir, Redis: e.rdb, Resync: -1})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	waitFor := func(cond func() bool, what string) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for !cond() {
			if time.Now().After(deadline) {
				t.Fatalf("timeout waiting for %s", what)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	e.activate(t, contract.ModelRegistry{Version: "v1", SHA256: e.sha, Mode: "shadow"})
	// the subscription may not be established yet: keep publishing until the registry reacts
	waitFor(func() bool {
		e.rdb.Publish(context.Background(), contract.ConfigEventsChannel, `{"type":"model.changed"}`)
		return r.Version() == "v1"
	}, "v1")
	e.activate(t, contract.ModelRegistry{Version: "v2", SHA256: e.sha, Mode: "active"})
	e.rdb.Publish(context.Background(), contract.ConfigEventsChannel, `{"type":"link.upsert"}`) // ignored type
	e.rdb.Publish(context.Background(), contract.ConfigEventsChannel, `{"type":"model.changed"}`)
	waitFor(func() bool { return r.Version() == "v2" && r.ModeFor("x") == engine.ModelActive }, "v2")
}

func TestEngineIntegration(t *testing.T) {
	e := setup(t)
	e.install(t, "v1", e.raw)
	r := New(Config{Dir: e.dir, Redis: e.rdb})
	e.activate(t, contract.ModelRegistry{Version: "v1", SHA256: e.sha, Mode: "active", ActiveOrgs: []string{"o1"}})
	if err := r.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	eng, err := engine.New(engine.Config{Model: r}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// no collectors: z_rule = bias; the model decides the adjustment, within the clamp.
	for org, wantApplied := range map[string]bool{"o1": true, "o2": false} {
		rc := newRC(org)
		d := eng.Decide(context.Background(), rc, engine.Policy{ModelMode: r.ModeFor(org)})
		if d.ModelVersion != "v1" || d.ModelApplied != wantApplied || len(d.Degraded) != 0 {
			t.Fatalf("%s: %+v", org, d)
		}
	}
}
