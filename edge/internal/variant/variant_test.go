package variant

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
)

type vectors struct {
	Canon []struct {
		Payload   string `json:"payload"`
		Canonical string `json:"canonical"`
	} `json:"canon"`
	Variant File `json:"variant"`
	Flows   []struct {
		TID  string `json:"tid"`
		Wire string `json:"wire"`
		Orig string `json:"orig"`
	} `json:"flows"`
}

func loadVectors(t *testing.T) vectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/vm_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestCanonicalMatchesJS(t *testing.T) {
	for i, c := range loadVectors(t).Canon {
		dec := json.NewDecoder(bytes.NewReader([]byte(c.Payload)))
		dec.UseNumber()
		var x map[string]any
		if err := dec.Decode(&x); err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		if err := writeCanonical(&b, x, true); err != nil {
			t.Fatal(err)
		}
		if b.String() != c.Canonical {
			t.Fatalf("case %d:\n go %s\n js %s", i, b.String(), c.Canonical)
		}
	}
}

func TestCheckFlow(t *testing.T) {
	v := loadVectors(t)
	vr, err := New(v.Variant)
	if err != nil {
		t.Fatal(err)
	}
	for i, f := range v.Flows {
		orig, err := vr.Check([]byte(f.Wire), f.TID)
		if err != nil {
			t.Fatalf("flow %d: %v", i, err)
		}
		var a, b map[string]any
		_ = json.Unmarshal(orig, &a)
		_ = json.Unmarshal([]byte(f.Orig), &b)
		a2, _ := json.Marshal(stripVM(a))
		b2, _ := json.Marshal(b)
		if !bytes.Equal(a2, b2) {
			t.Fatalf("flow %d: payload differs\n%s\n%s", i, a2, b2)
		}
		// Wrong ticket id, tampered wire and unknown keys must all be rejected.
		if _, err := vr.Check([]byte(f.Wire), f.TID[:21]+"y"); err != ErrBadToken {
			t.Fatalf("flow %d: wrong tid: %v", i, err)
		}
		if _, err := vr.Check(bytes.Replace([]byte(f.Wire), []byte(`"`+vr.nameOf("v")+`":1`), []byte(`"`+vr.nameOf("v")+`":2`), 1), f.TID); err == nil && bytes.Contains([]byte(f.Wire), []byte(`":1,`)) {
			t.Fatalf("flow %d: tampered value accepted", i)
		}
		if _, err := vr.Check([]byte(`{"zzzzz":1}`), f.TID); err != ErrUnmapped {
			t.Fatalf("flow %d: unknown key: %v", i, err)
		}
	}
	// A payload from another variant's map must not validate.
	other := v.Variant
	other.ID = 8
	other.Map = map[string]string{}
	for p, n := range v.Variant.Map {
		other.Map[p] = "q" + n
	}
	ov, err := New(other)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ov.Check([]byte(v.Flows[0].Wire), v.Flows[0].TID); err == nil {
		t.Fatal("payload mapped for variant 7 accepted by variant 8")
	}
}

func stripVM(m map[string]any) map[string]any {
	delete(m, "vm")
	return m
}

// nameOf is a test helper: the wire name of a top-level key.
func (v *Variant) nameOf(key string) string {
	for n, k := range v.rev[""] {
		if k == key {
			return n
		}
	}
	return ""
}

func TestLoadRejectsBadFiles(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(dir+"/variants", 0o755)
	if _, err := Load(dir, []int{0}); err == nil {
		t.Fatal("missing file must fail")
	}
	_ = os.WriteFile(dir+"/variants/0.json", []byte(`{"id":1,"map":{"a":"b"},"program":[0,1,17,0]}`), 0o644)
	if _, err := Load(dir, []int{0}); err == nil {
		t.Fatal("id mismatch must fail")
	}
}
