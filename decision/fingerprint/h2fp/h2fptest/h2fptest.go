// Package h2fptest loads the captured real-client HTTP/2 fixtures in
// h2fp/testdata/captures for use in tests of h2fp and the l2http signals.
package h2fptest

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"antibot/decision/signal"
)

// Capture is one captured client request (see cmd/h2capture).
type Capture struct {
	Label       string `json:"label"`
	Client      string `json:"client"` // the User-Agent the client sent
	Frames      []frame
	PseudoOrder []string
	Headers     []signal.Header `json:"-"`
}

type frame struct {
	Type    uint8  `json:"type"`
	Flags   uint8  `json:"flags"`
	Stream  uint32 `json:"stream"`
	Payload []byte `json:"payload"`
}

// H2 returns the capture as the H2Info the edge would build.
func (c *Capture) H2() *signal.H2Info {
	fs := make([]signal.H2Frame, len(c.Frames))
	for i, f := range c.Frames {
		fs[i] = signal.H2Frame{Type: f.Type, Flags: f.Flags, StreamID: f.Stream, Payload: f.Payload}
	}
	return &signal.H2Info{Frames: fs, PseudoHeaderOrder: c.PseudoOrder}
}

// Dir returns the absolute path of testdata/captures.
func Dir() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "testdata", "captures")
}

// Load reads one capture by label.
func Load(label string) (*Capture, error) {
	b, err := os.ReadFile(filepath.Join(Dir(), label+".json"))
	if err != nil {
		return nil, err
	}
	// Headers use lowercase keys in the file.
	var tmp struct {
		Label       string   `json:"label"`
		Client      string   `json:"client"`
		Frames      []frame  `json:"frames"`
		PseudoOrder []string `json:"pseudo_order"`
		Headers     []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"headers"`
	}
	if err := json.Unmarshal(b, &tmp); err != nil {
		return nil, fmt.Errorf("h2fptest: %s: %w", label, err)
	}
	c := &Capture{Label: tmp.Label, Client: tmp.Client, Frames: tmp.Frames, PseudoOrder: tmp.PseudoOrder}
	for _, h := range tmp.Headers {
		c.Headers = append(c.Headers, signal.Header{Name: h.Name, Value: h.Value})
	}
	return c, nil
}

// Labels lists all available capture labels, sorted.
func Labels() ([]string, error) {
	ents, err := os.ReadDir(Dir())
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if n := e.Name(); strings.HasSuffix(n, ".json") {
			out = append(out, strings.TrimSuffix(n, ".json"))
		}
	}
	sort.Strings(out)
	return out, nil
}
