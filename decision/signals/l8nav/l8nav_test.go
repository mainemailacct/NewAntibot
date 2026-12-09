package l8nav

import (
	"context"
	"fmt"
	"math/rand"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"antibot/decision/signal"
)

var t0 = time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

type env struct {
	mr  *miniredis.Miniredis
	rdb *redis.Client
	rec *Recorder
	c   signal.Collector
	now time.Time
}

func setup(t *testing.T) *env {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { rdb.Close() })
	e := &env{mr: mr, rdb: rdb, rec: NewRecorder(rdb), now: t0}
	e.c = New(rdb, func() time.Time { return e.now })
	return e
}

func (e *env) hit(t *testing.T, link, dev, ip string, at time.Time) {
	t.Helper()
	if err := e.rec.Record(context.Background(), "org", link, fmt.Sprintf("r-%s-%d", link, at.UnixNano()), dev, ip, at); err != nil {
		t.Fatal(err)
	}
}

func (e *env) collect(t *testing.T, link, dev, ip, asn string, private bool) map[string]signal.Signal {
	t.Helper()
	rc := &signal.RequestContext{RequestID: "cur", OrgID: "org", LinkID: link, IPHash: ip, Attrs: map[string]string{"device_id": dev}}
	rc.Enrich.ASNClass = signal.ASNClass(asn)
	rc.Enrich.IsPrivate = private
	s, err := e.c.Collect(context.Background(), rc)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]signal.Signal{}
	for _, x := range s {
		m[x.ID] = x
	}
	return m
}

func weight(id string) float64 {
	for _, d := range Defs() {
		if d.ID == id {
			return d.DefaultWeight
		}
	}
	return 0
}

func points(s signal.Signal) float64 { return weight(s.ID) * s.Score * s.Confidence }

func TestNormalUserThreeLinksInAMinute(t *testing.T) {
	e := setup(t)
	for i, d := range []int{0, 17, 41} {
		e.hit(t, fmt.Sprintf("l%d", i), "dev", "ip", t0.Add(time.Duration(d)*time.Second-45*time.Second))
	}
	if s := e.collect(t, "l9", "dev", "ip", "residential", false); len(s) != 0 {
		t.Fatalf("normal browsing flagged: %v", s)
	}
	// Refreshing the same link many times is not enumeration either.
	for i, off := range []int{13, 41, 52, 96, 140, 188, 250, 262, 330, 391} {
		_ = i
		e.hit(t, "same", "dev2", "ip2", t0.Add(-time.Duration(off)*time.Second))
	}
	if s := e.collect(t, "same", "dev2", "ip2", "residential", false); len(s) != 0 {
		t.Fatalf("same link refreshed: %v", s)
	}
}

func TestEnumerationAndBurstDevice(t *testing.T) {
	e := setup(t)
	for i := 0; i < 9; i++ {
		e.hit(t, fmt.Sprintf("l%d", i), "dev", "ip", t0.Add(-time.Duration(9-i)*time.Second*3/2))
	}
	s := e.collect(t, "l10", "dev", "ip", "residential", false)
	if s[IDEnumeration].Score < 0.7 || s[IDLinkBurst].Score == 0 {
		t.Fatalf("%v", s)
	}
	// Seven distinct links in 60 s: below the enumeration threshold.
	e2 := setup(t)
	for i := 0; i < 6; i++ {
		e2.hit(t, fmt.Sprintf("l%d", i), "d", "i", t0.Add(-time.Duration(50-i*8)*time.Second))
	}
	if s := e2.collect(t, "l7", "d", "i", "residential", false); func() bool { _, ok := s[IDEnumeration]; return ok }() {
		t.Fatalf("%v", s)
	}
}

func TestUniformTiming(t *testing.T) {
	e := setup(t)
	for i := 0; i < 8; i++ {
		e.hit(t, "same", "bot", "ipb", t0.Add(-time.Duration(8-i)*2*time.Second))
	}
	s := e.collect(t, "same", "bot", "ipb", "residential", false)
	if s[IDUniformTiming].Score < 0.9 {
		t.Fatalf("%v", s)
	}
	// Human timing is irregular.
	e2 := setup(t)
	rnd := rand.New(rand.NewSource(7))
	at := t0.Add(-5 * time.Minute)
	for i := 0; i < 8; i++ {
		e2.hit(t, "same", "h", "iph", at)
		at = at.Add(time.Duration(2000+rnd.Intn(30000)) * time.Millisecond)
	}
	e2.now = at
	if s := e2.collect(t, "same", "h", "iph", "residential", false); len(s) != 0 {
		t.Fatalf("%v", s)
	}
}

func TestNotFoundProbesAreIPKeyedAndCapped(t *testing.T) {
	e := setup(t)
	for i := 0; i < 30; i++ {
		_ = e.rec.Record404(context.Background(), "scanner")
	}
	s := e.collect(t, "", "", "scanner", "datacenter", false)
	if got := s[IDEnumeration]; got.Score != IPScoreCap || points(got) > 1.5 {
		t.Fatalf("%+v", got)
	}
	if s := e.collect(t, "", "", "scanner", "mobile", false); s[IDEnumeration].Score != IPScoreCap/2 {
		t.Fatalf("mobile must halve: %v", s)
	}
	if s := e.collect(t, "", "", "scanner", "datacenter", true); len(s) != 0 {
		t.Fatalf("private IP must be neutral: %v", s)
	}
	if s := e.collect(t, "", "", "quiet", "residential", false); len(s) != 0 {
		t.Fatal(s)
	}
	if ttl := e.mr.TTL(Key404 + "scanner"); ttl <= 0 {
		t.Fatal("404 counter needs a TTL")
	}
}

// Guardrail: a corporate NAT with many people behind one IP never produces an IP-only
// signal above 1.5 points, even for adversarially regular arrival times.
func TestCorporateNATGuardrail(t *testing.T) {
	for _, asn := range []string{"business", "residential", "mobile", "education"} {
		e := setup(t)
		for i := 0; i < 150; i++ { // 150 employees, each opening their own link, perfectly paced
			e.hit(t, fmt.Sprintf("link-%d", i), fmt.Sprintf("dev-%d", i), "nat-ip", t0.Add(-time.Duration(150-i)*400*time.Millisecond))
		}
		for i := 0; i < 40; i++ {
			_ = e.rec.Record404(context.Background(), "nat-ip")
		}
		// A new employee with a fresh device (no device history).
		s := e.collect(t, "link-x", "newdev", "nat-ip", asn, false)
		for id, sg := range s {
			if p := points(sg); p > 1.5 {
				t.Errorf("%s %s: %.2f points from IP-only evidence", asn, id, p)
			}
		}
		if len(s) == 0 {
			t.Errorf("%s: expected some (capped) IP evidence in this extreme scenario", asn)
		}
	}
	// Realistic NAT: 40 users over a minute at random times, one link each: below every threshold.
	e := setup(t)
	rnd := rand.New(rand.NewSource(1))
	for i := 0; i < 40; i++ {
		e.hit(t, fmt.Sprintf("link-%d", i), fmt.Sprintf("dev-%d", i), "nat-ip", t0.Add(-time.Duration(rnd.Intn(300000))*time.Millisecond))
	}
	if s := e.collect(t, "link-x", "newdev", "nat-ip", "business", false); len(s) != 0 {
		t.Fatalf("realistic NAT flagged: %v", s)
	}
}

func TestRecorderTrimAndTTL(t *testing.T) {
	e := setup(t)
	for i := 0; i < 230; i++ {
		e.hit(t, fmt.Sprintf("l%d", i), "dev", "ip", t0.Add(-time.Duration(i)*time.Millisecond))
	}
	if n, _ := e.rdb.ZCard(context.Background(), KeyDevice+"dev").Result(); n != 200 {
		t.Fatalf("zset size %d", n)
	}
	if ttl := e.mr.TTL(KeyIP + "ip"); ttl != 10*time.Minute {
		t.Fatal(ttl)
	}
	// The newest entries survive the trim.
	if _, err := e.rdb.ZScore(context.Background(), KeyDevice+"dev", SlugHash("org", "l0")+fmt.Sprintf(":r-l0-%d", t0.UnixNano())).Result(); err != nil {
		t.Fatalf("newest entry trimmed: %v", err)
	}
}

func TestRedisErrorAndNoIdentity(t *testing.T) {
	e := setup(t)
	if s, err := e.c.Collect(context.Background(), &signal.RequestContext{}); s != nil || err != nil {
		t.Fatal("no identity must be silent")
	}
	e.mr.Close()
	rc := &signal.RequestContext{IPHash: "ip", Attrs: map[string]string{}}
	if _, err := e.c.Collect(context.Background(), rc); err == nil {
		t.Fatal("redis error must be a collector error")
	}
	if signal.IsInline(e.c) || !signal.RunsIn(e.c, signal.PhaseRequest) || signal.RunsIn(e.c, signal.PhaseSensor) {
		t.Fatal("meta")
	}
}

func TestFunnelSkipBeaconPhase(t *testing.T) {
	c := New(nil, nil)
	if got := c.(signal.PhasedCollector).Phases(); len(got) != 2 || got[1] != signal.PhaseBeacon {
		t.Fatalf("phases %v", got)
	}
	vis, hid := true, false
	cases := []struct {
		name  string
		nav   *signal.BeaconNav
		score float64
	}{
		{"no nav", nil, 0},
		{"unmeasured dwell", &signal.BeaconNav{Views: 1, Visible: &hid}, 0},
		{"normal visit", &signal.BeaconNav{Views: 1, DwellMs: 4200, Visible: &vis}, 0},
		{"background tab, long dwell", &signal.BeaconNav{Views: 1, DwellMs: 20000, Visible: &hid}, 0},
		{"quick but visible, 800ms", &signal.BeaconNav{Views: 1, DwellMs: 800, Visible: &vis}, 0},
		{"bounce under 300 ms", &signal.BeaconNav{Views: 1, DwellMs: 120, Visible: &vis}, 0.5},
		{"never visible, 1 s", &signal.BeaconNav{Views: 1, DwellMs: 1000, Visible: &hid}, 0.8},
		{"never visible and bounce", &signal.BeaconNav{Views: 1, DwellMs: 100, Visible: &hid}, 0.8},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rc := &signal.RequestContext{Phase: signal.PhaseBeacon, Beacon: &signal.BeaconData{Nav: tc.nav}}
			got, err := c.Collect(context.Background(), rc)
			if err != nil {
				t.Fatal(err)
			}
			if tc.score == 0 {
				if len(got) != 0 {
					t.Fatalf("unexpected %v", got)
				}
				return
			}
			if len(got) != 1 || got[0].ID != IDFunnelSkip || got[0].Score != tc.score {
				t.Fatalf("got %+v", got)
			}
			// FP guardrail: never more than 1 point from this signal.
			if pts := weight(IDFunnelSkip) * got[0].Score * got[0].Confidence; pts >= 1 {
				t.Fatalf("points %.2f", pts)
			}
		})
	}
	if got, _ := c.Collect(context.Background(), &signal.RequestContext{Phase: signal.PhaseBeacon}); len(got) != 0 {
		t.Fatal("nil beacon must emit nothing")
	}
}
