package pool

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

var key = []byte("pool-test-key-0123456789")

func TestIDs(t *testing.T) {
	a, b := PoolID(key, KindIP, "x"), PoolID(key, KindDevice, "x")
	if len(a) != 22 || a == b || a != PoolID(key, KindIP, "x") || a == PoolID([]byte("other"), KindIP, "x") {
		t.Fatal("pool id")
	}
	if len(OrgTag(key, "o1")) != 11 || OrgTag(key, "o1") == OrgTag(key, "o2") {
		t.Fatal("org tag")
	}
}

func obs() Observation {
	return Observation{OrgID: "o1", Action: "BLOCK", IPHash: "iph", DeviceHash: "dh", Kid: "kid"}
}

func TestBuildExclusions(t *testing.T) {
	now := time.Now()
	if r := Build(key, obs(), now); len(r) != 3 || r[0].Sev != SevBot {
		t.Fatalf("%v", r)
	}
	o := obs()
	o.Action = "DECEIVE"
	if r := Build(key, o, now); r[0].Sev != SevDeceive {
		t.Fatal("deceive sev")
	}
	o.TrapVeto = true
	if r := Build(key, o, now); r[0].Sev != SevTrap {
		t.Fatal("trap sev")
	}
	for name, mut := range map[string]func(*Observation){
		"allow":       func(o *Observation) { o.Action = "ALLOW" },
		"challenge":   func(o *Observation) { o.Action = "CHALLENGE" },
		"verified":    func(o *Observation) { o.Verified = true },
		"whitelisted": func(o *Observation) { o.Whitelisted = true },
		"noorg":       func(o *Observation) { o.OrgID = "" },
	} {
		o := obs()
		mut(&o)
		if r := Build(key, o, now); r != nil {
			t.Fatalf("%s: %v", name, r)
		}
	}
	o = obs()
	o.IPShared = true // mobile, CGNAT, private
	r := Build(key, o, now)
	if len(r) != 2 || r[0].Kind != KindDevice {
		t.Fatalf("shared ip: %v", r)
	}
	if Build(nil, obs(), now) != nil {
		t.Fatal("no key")
	}
}

func TestPrivacyOnWire(t *testing.T) {
	o := obs()
	o.IPHash, o.DeviceHash, o.Kid, o.OrgID = "IPHASHSECRET", "DEVHASHSECRET", "KIDSECRET", "org-uuid-secret"
	for _, r := range Build(key, o, time.Now()) {
		b, _ := json.Marshal(r)
		for _, s := range []string{"IPHASHSECRET", "DEVHASHSECRET", "KIDSECRET", "org-uuid-secret"} {
			if strings.Contains(string(b), s) {
				t.Fatalf("%s leaks %s", b, s)
			}
		}
	}
}

func TestApplyAndCount(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	ctx := context.Background()
	now := time.Now()
	mk := func(org string, sev int, at time.Time) Report {
		return Report{V: 1, Kind: KindDevice, H: PoolID(key, KindDevice, "d"), O: OrgTag(key, org), Sev: sev, TS: at.UnixMilli()}
	}
	for i := 0; i < 50; i++ { // poisoning: one org, many reports, counts once
		if ok, err := Apply(ctx, rdb, mk("a", 2, now), now, 0); err != nil || !ok {
			t.Fatal(err)
		}
	}
	k := AggKey(KindDevice, PoolID(key, KindDevice, "d"))
	if n, _ := rdb.ZCard(ctx, k).Result(); n != 1 {
		t.Fatalf("zcard %d", n)
	}
	Apply(ctx, rdb, mk("b", 3, now), now, 0)
	// A lower-severity later report never lowers the score.
	Apply(ctx, rdb, mk("b", 1, now.Add(time.Second)), now, 0)
	if s, _ := rdb.ZScore(ctx, k, OrgTag(key, "b")).Result(); int(s/scoreUnit) != 3 {
		t.Fatalf("score %v", s)
	}
	if ttl := mr.TTL(k); ttl < 6*24*time.Hour {
		t.Fatalf("ttl %v", ttl)
	}
	res, err := Count(ctx, rdb, []string{k}, []bool{true}, OrgTag(key, "a"), now)
	if err != nil || res.Orgs != 1 || !res.Strong {
		t.Fatalf("%v %v", res, err)
	}
	// An entry older than 7 days is ignored.
	Apply(ctx, rdb, mk("old", 2, now.Add(-8*24*time.Hour)), now, 0)
	if res, _ = Count(ctx, rdb, []string{k}, []bool{true}, "", now); res.Orgs != 2 {
		t.Fatalf("window: %v", res)
	}
	if _, err := Apply(ctx, rdb, Report{V: 2}, now, 0); err == nil {
		t.Fatal("invalid report accepted")
	}
}

func TestApplyRateLimitAndBound(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	ctx, now := context.Background(), time.Now()
	r := Report{V: 1, Kind: KindIP, H: PoolID(key, KindIP, "x"), O: OrgTag(key, "flood"), Sev: 2, TS: now.UnixMilli()}
	dropped := 0
	for i := 0; i < 10; i++ {
		if ok, _ := Apply(ctx, rdb, r, now, 4); !ok {
			dropped++
		}
	}
	if dropped != 6 {
		t.Fatalf("dropped %d", dropped)
	}
	for i := 0; i < MaxMembers+50; i++ {
		r.O = OrgTag(key, fmt.Sprintf("org-%d", i))
		Apply(ctx, rdb, r, now, 0)
	}
	if n, _ := rdb.ZCard(ctx, AggKey(KindIP, r.H)).Result(); n > MaxMembers {
		t.Fatalf("unbounded %d", n)
	}
}
