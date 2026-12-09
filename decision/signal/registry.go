package signal

import (
	"errors"
	"fmt"
	"sort"
	"sync"
)

// Registry is a thread-safe registry of signal Defs. Collectors' Defs() are
// registered at wiring time.
type Registry struct {
	mu   sync.RWMutex
	defs map[string]Def
}

// NewRegistry returns an empty Registry.
func NewRegistry() *Registry { return &Registry{defs: make(map[string]Def)} }

// Register adds defs. It returns an error on an empty ID, an invalid Layer or
// a duplicate ID; defs preceding the offending one in the call stay registered.
func (r *Registry) Register(defs ...Def) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, d := range defs {
		if d.ID == "" {
			return errors.New("signal: empty def ID")
		}
		if !d.Layer.Valid() {
			return fmt.Errorf("signal: def %q has invalid layer %d", d.ID, d.Layer)
		}
		if _, dup := r.defs[d.ID]; dup {
			return fmt.Errorf("signal: duplicate def ID %q", d.ID)
		}
		r.defs[d.ID] = d
	}
	return nil
}

// Lookup returns the Def registered under id.
func (r *Registry) Lookup(id string) (Def, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	d, ok := r.defs[id]
	return d, ok
}

// All returns every registered Def sorted by ID.
func (r *Registry) All() []Def {
	r.mu.RLock()
	out := make([]Def, 0, len(r.defs))
	for _, d := range r.defs {
		out = append(out, d)
	}
	r.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
