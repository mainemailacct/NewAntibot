package signal

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestSensorDataRoundTrip(t *testing.T) {
	files, _ := filepath.Glob("../../contracts/schemas/examples/sensor-payload.*.json")
	if len(files) < 4 {
		t.Fatalf("want >= 4 sensor examples, got %d", len(files))
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var sd SensorData
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&sd); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		enc, _ := json.Marshal(&sd)
		var a, b any
		_ = json.Unmarshal(raw, &a)
		_ = json.Unmarshal(enc, &b)
		if !reflect.DeepEqual(a, b) {
			t.Errorf("%s: round trip differs\n got: %s\nwant: %s", f, enc, raw)
		}
	}
}

type fakeColl struct{}

func (fakeColl) Name() string                                                   { return "f" }
func (fakeColl) Layer() Layer                                                   { return LayerNetwork }
func (fakeColl) Defs() []Def                                                    { return nil }
func (fakeColl) Collect(_ context.Context, _ *RequestContext) ([]Signal, error) { return nil, nil }

type phasedColl struct{ fakeColl }

func (phasedColl) Phases() []Phase { return []Phase{PhaseSensor} }

func TestRunsIn(t *testing.T) {
	if !RunsIn(fakeColl{}, "") || !RunsIn(fakeColl{}, PhaseRequest) || RunsIn(fakeColl{}, PhaseSensor) {
		t.Fatal("unphased collector must run only in request phase")
	}
	if RunsIn(phasedColl{}, PhaseRequest) || !RunsIn(phasedColl{}, PhaseSensor) {
		t.Fatal("phased collector")
	}
}

func TestDeviceHashVectors(t *testing.T) {
	raw, err := os.ReadFile("../../contracts/test-vectors/device-hash.json")
	if err != nil {
		t.Fatal(err)
	}
	var vf struct {
		Vectors []struct {
			Name      string          `json:"name"`
			Key       string          `json:"key"`
			Sensor    json.RawMessage `json:"sensor"`
			Canonical string          `json:"canonical"`
			Expected  string          `json:"expected"`
			Complete  bool            `json:"complete"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatal(err)
	}
	if len(vf.Vectors) < 5 {
		t.Fatalf("want >= 5 vectors, got %d", len(vf.Vectors))
	}
	for _, v := range vf.Vectors {
		var sd SensorData
		if err := json.Unmarshal(v.Sensor, &sd); err != nil {
			t.Fatal(err)
		}
		if got := DeviceCanonical(&sd); got != v.Canonical {
			t.Errorf("%s canonical: got %q want %q", v.Name, got, v.Canonical)
		}
		if got := DeviceHashOfCanonical([]byte(v.Key), v.Canonical); got != v.Expected {
			t.Errorf("%s hash: got %s want %s", v.Name, got, v.Expected)
		}
		want := ""
		if v.Complete {
			want = v.Expected
		}
		if got := DeviceHash([]byte(v.Key), &sd); got != want {
			t.Errorf("%s DeviceHash (complete=%v): got %q want %q", v.Name, v.Complete, got, want)
		}
		if DeviceComplete(&sd) != v.Complete {
			t.Errorf("%s DeviceComplete != %v", v.Name, v.Complete)
		}
	}
	if DeviceCanonical(nil) != "v1||||||||||||" {
		t.Errorf("nil canonical: %q", DeviceCanonical(nil))
	}
}
