package wire_test

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"antibot/decision/engine"
	"antibot/decision/signal"
	"antibot/decision/signals/l8pool"
	"antibot/edge/internal/wire"
)

type catalogEntry struct {
	ID            string  `json:"id"`
	Layer         int     `json:"layer"`
	DefaultWeight float64 `json:"defaultWeight"`
	Category      string  `json:"category"`
	Description   string  `json:"description"`
	Veto          string  `json:"veto"`
}

func loadCatalog(t *testing.T) map[string]catalogEntry {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "contracts", "signal-catalog.json"))
	if err != nil {
		t.Fatal(err)
	}
	var list []catalogEntry
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	m := make(map[string]catalogEntry, len(list))
	for _, e := range list {
		m[e.ID] = e
	}
	return m
}

// Fix 5: the hand-mirrored catalogue entry (decision/cmd/catalog edgeLocal) equals the edge's Def.
func TestClearanceDefEqualsCatalogue(t *testing.T) {
	defs := wire.NewClearanceCollector().Defs()
	if len(defs) != 1 {
		t.Fatalf("defs %v", defs)
	}
	d := defs[0]
	e, ok := loadCatalog(t)[d.ID]
	if !ok {
		t.Fatalf("%s missing from contracts/signal-catalog.json", d.ID)
	}
	if e.Layer != int(d.Layer) || e.DefaultWeight != d.DefaultWeight || e.Category != string(d.Category) || e.Description != d.Description || e.Veto != "none" {
		t.Fatalf("catalogue %+v != edge Def %+v", e, d)
	}
}

// Fix 4: Build registers every M1 and M2 collector, and every Def matches the catalogue.
func TestBuildRegistersAllCollectors(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { rdb.Close() })
	w, err := wire.Build(context.Background(), wire.Deps{Redis: rdb, DataDir: t.TempDir(), Refresh: -1, Pool: l8pool.Config{Key: []byte("0123456789abcdef-pool")}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.Close)
	got := map[string]bool{}
	sensorPhase := map[string]bool{}
	cat := loadCatalog(t)
	reg := signal.NewRegistry()
	for _, c := range w.Collectors {
		got[c.Name()] = true
		if pc, ok := c.(signal.PhasedCollector); ok {
			for _, p := range pc.Phases() {
				if p == signal.PhaseSensor {
					sensorPhase[c.Name()] = true
				}
			}
		}
		for _, d := range c.Defs() {
			if err := reg.Register(d); err != nil {
				t.Fatal(err)
			}
			e, ok := cat[d.ID]
			veto := "none"
			switch d.Veto {
			case signal.VetoAllow:
				veto = "allow"
			case signal.VetoBot:
				veto = "bot"
			}
			if !ok || e.Layer != int(d.Layer) || e.DefaultWeight != d.DefaultWeight || e.Category != string(d.Category) || e.Description != d.Description || e.Veto != veto {
				t.Errorf("%s not in catalogue / differs: %+v vs %+v", d.ID, e, d)
			}
			delete(cat, d.ID)
		}
	}
	for _, n := range []string{"l6behavior", "l7challenge", "l7keyhist", "l7botauth", "l8nav", "l8trap", "l8pool"} {
		if !got[n] {
			t.Errorf("M3 collector %s not wired", n)
		}
	}
	if w.KeyObserver.S == nil || w.Nav == nil {
		t.Error("key observer / nav recorder not wired")
	}
	for _, n := range []string{"l2session", "l3browser", "l4device", "l4history", "l5consistency"} {
		if !got[n] {
			t.Errorf("collector %s not wired", n)
		}
		if !sensorPhase[n] {
			t.Errorf("collector %s must run in the sensor phase", n)
		}
	}
	if len(cat) != 0 {
		t.Errorf("catalogue signals with no wired collector: %v", cat)
	}
	if w.Observer.S == nil {
		t.Error("device-history observer not wired")
	}
}

// T-036a: two human sightings of a device key on two UTC days make the sensor
// phase emit l7.key.continuity (real keyhist + l7keyhist over miniredis, fake clock).
func TestKeyContinuityAfterTwoDays(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { rdb.Close() })
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	w, err := wire.Build(context.Background(), wire.Deps{Redis: rdb, DataDir: t.TempDir(), Refresh: -1, BotAuthNoFetch: true,
		Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.Close)
	eng, err := engine.NewWithOptions(engine.Config{CollectorTimeout: time.Second, SensorCollectorTimeout: time.Second, Registry: signal.NewRegistry()}, w.Enricher, nil, w.Collectors...)
	if err != nil {
		t.Fatal(err)
	}
	const kid = "AbCdEfGhIjKlMnOpQrStUv"
	decide := func() engine.Decision {
		rc := &signal.RequestContext{RequestID: "r", ClientIP: netip.MustParseAddr("203.0.113.9"), Phase: signal.PhaseSensor,
			Attrs: map[string]string{signal.AttrKeyStatus: signal.KeyOK, signal.AttrKid: kid}}
		return eng.Decide(context.Background(), rc, engine.Policy{})
	}
	has := func(d engine.Decision) bool {
		for _, c := range d.Contributions {
			if c.SignalID == "l7.key.continuity" {
				return true
			}
		}
		return false
	}
	if has(decide()) {
		t.Fatal("continuity without history")
	}
	obs := func() {
		if err := w.KeyObserver.Observe(context.Background(), kid, "dh1", "chrome", "human"); err != nil {
			t.Fatal(err)
		}
	}
	obs()
	now = now.Add(24 * time.Hour)
	if has(decide()) {
		t.Fatal("continuity after one sighting")
	}
	obs()
	if !has(decide()) {
		t.Fatal("no l7.key.continuity after two human sightings on two days")
	}
}
