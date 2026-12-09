package signal

import (
	"encoding/json"
	"net/netip"
	"os"
	"sync"
	"testing"
)

func TestRegistry(t *testing.T) {
	r := NewRegistry()
	if err := r.Register(Def{ID: "l1.b", Layer: LayerNetwork}, Def{ID: "l1.a", Layer: LayerNetwork, DefaultWeight: -1}); err != nil {
		t.Fatal(err)
	}
	if err := r.Register(Def{ID: "l1.a", Layer: LayerNetwork}); err == nil {
		t.Fatal("expected duplicate error")
	}
	if err := r.Register(Def{ID: "", Layer: LayerNetwork}); err == nil {
		t.Fatal("expected empty ID error")
	}
	if err := r.Register(Def{ID: "x", Layer: 0}); err == nil {
		t.Fatal("expected invalid layer error")
	}
	if err := r.Register(Def{ID: "x", Layer: 9}); err == nil {
		t.Fatal("expected invalid layer error")
	}
	if d, ok := r.Lookup("l1.a"); !ok || d.DefaultWeight != -1 {
		t.Fatalf("lookup: %v %v", d, ok)
	}
	if _, ok := r.Lookup("nope"); ok {
		t.Fatal("unexpected hit")
	}
	all := r.All()
	if len(all) != 2 || all[0].ID != "l1.a" || all[1].ID != "l1.b" {
		t.Fatalf("All not sorted: %v", all)
	}
}

func TestRegistryConcurrent(t *testing.T) {
	r := NewRegistry()
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = r.Register(Def{ID: "same", Layer: LayerHTTP})
			r.All()
			r.Lookup("same")
		}()
	}
	wg.Wait()
	if len(r.All()) != 1 {
		t.Fatal("expected exactly one def")
	}
}

type vectorFile struct {
	Vectors []struct {
		Key      string `json:"key"`
		Input    string `json:"input"`
		Expected string `json:"expected"`
	} `json:"vectors"`
}

func TestHashIPVectors(t *testing.T) {
	b, err := os.ReadFile("../../contracts/test-vectors/iphash.json")
	if err != nil {
		t.Fatal(err)
	}
	var vf vectorFile
	if err := json.Unmarshal(b, &vf); err != nil {
		t.Fatal(err)
	}
	if len(vf.Vectors) < 8 {
		t.Fatalf("need >= 8 vectors, have %d", len(vf.Vectors))
	}
	for _, v := range vf.Vectors {
		ip, err := netip.ParseAddr(v.Input)
		if err != nil {
			t.Fatalf("%s: %v", v.Input, err)
		}
		if got := HashIP([]byte(v.Key), ip); got != v.Expected {
			t.Errorf("%s: got %s want %s", v.Input, got, v.Expected)
		}
	}
}

func TestHashIPUnmapAndLen(t *testing.T) {
	k := []byte("k")
	a := HashIP(k, netip.MustParseAddr("1.2.3.4"))
	b := HashIP(k, netip.MustParseAddr("::ffff:1.2.3.4"))
	if a != b || len(a) != 32 {
		t.Fatalf("a=%s b=%s", a, b)
	}
}
