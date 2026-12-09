// Command l6eval replays recorded l6 aggregates (JSON array of {profile, scene, l6}) through the L6 collector and
// prints, per profile and scene, how often l6.pointer.linear / l6.pointer.synthetic fire. "before" strips the 18.4 fields
// (stepCv, turnMax), which reproduces the pre-18.4 rules exactly:
//
//	go run ./decision/cmd/l6eval docs/reports/m5/l6/aggregates.json
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"

	"antibot/decision/signal"
	"antibot/decision/signals/l6behavior"
)

type row struct {
	Profile string           `json:"profile"`
	Scene   string           `json:"scene"`
	L6      *signal.Behavior `json:"l6"`
}

type counts struct{ n, linBefore, linAfter, synAfter, bothNew int }

func fired(b *signal.Behavior) map[string]bool {
	rc := &signal.RequestContext{Phase: signal.PhaseChallenge, Behavior: b}
	sigs, _ := l6behavior.New().Collect(context.Background(), rc)
	m := map[string]bool{}
	for _, s := range sigs {
		m[s.ID] = true
	}
	return m
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: l6eval aggregates.json")
		os.Exit(2)
	}
	raw, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	var rows []row
	if err := json.Unmarshal(raw, &rows); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	agg := map[string]*counts{}
	for _, r := range rows {
		if r.L6 == nil {
			continue
		}
		key := r.Profile + " / " + r.Scene
		c := agg[key]
		if c == nil {
			c = &counts{}
			agg[key] = c
		}
		c.n++
		after := fired(r.L6)
		old := *r.L6
		if old.Pointer != nil {
			p := *old.Pointer
			p.StepCv, p.TurnMax = nil, nil
			old.Pointer = &p
		}
		before := fired(&old)
		if before[l6behavior.IDLinear] {
			c.linBefore++
		}
		if after[l6behavior.IDLinear] {
			c.linAfter++
		}
		if after[l6behavior.IDSynthetic] {
			c.synAfter++
		}
		if after[l6behavior.IDLinear] || after[l6behavior.IDSynthetic] {
			c.bothNew++
		}
	}
	keys := make([]string, 0, len(agg))
	for k := range agg {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fmt.Println("| profile / scene | runs | linear before | linear after | synthetic after | linear or synthetic after |")
	fmt.Println("|---|---|---|---|---|---|")
	for _, k := range keys {
		c := agg[k]
		fmt.Printf("| %s | %d | %d | %d | %d | %d |\n", k, c.n, c.linBefore, c.linAfter, c.synAfter, c.bothNew)
	}
}
