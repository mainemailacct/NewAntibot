package variant

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// TestVMParity runs every JS-generated vector (>= 1,000 random programs x 3 inputs) through the Go interpreter.
func TestVMParity(t *testing.T) {
	raw, err := os.ReadFile("testdata/vm_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Cases []struct {
			P  []int64 `json:"p"`
			D  []int   `json:"d"`
			In []struct {
				Mem string  `json:"mem"`
				Out *string `json:"out"`
			} `json:"in"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Cases) < 1000 {
		t.Fatalf("only %d programs", len(f.Cases))
	}
	runs := 0
	for i, c := range f.Cases {
		for j, in := range c.In {
			mem, _ := hex.DecodeString(in.Mem)
			out, err := RunVM(c.P, mem, c.D)
			if in.Out == nil {
				if err == nil {
					t.Fatalf("case %d/%d: expected fault", i, j)
				}
				continue
			}
			if err != nil || hex.EncodeToString(out[:]) != *in.Out {
				t.Fatalf("case %d/%d: got %x err %v want %s", i, j, out, err, *in.Out)
			}
			runs++
		}
	}
	t.Logf("%d programs, %d runs identical to JS", len(f.Cases), runs)
}

func TestVMFaults(t *testing.T) {
	for name, p := range map[string][]int64{
		"underflow": {7}, "badop": {99}, "trunc": {0}, "jump": {19, 100}, "loop": {19, -2},
	} {
		if _, err := RunVM(p, []byte{1}, nil); err == nil {
			t.Errorf("%s: expected fault", name)
		}
	}
	if _, err := RunVM([]int64{0, 1}, nil, nil); err == nil {
		t.Error("empty mem must fault")
	}
}
