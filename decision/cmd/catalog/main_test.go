package main

import (
	"bytes"
	"os"
	"testing"
)

// TestCatalogFresh fails when contracts/signal-catalog.json is stale.
// Regenerate: go run ./decision/cmd/catalog > contracts/signal-catalog.json
func TestCatalogFresh(t *testing.T) {
	want, err := JSON()
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile("../../../contracts/signal-catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.ReplaceAll(got, []byte("\r\n"), []byte("\n")), want) {
		t.Fatal("contracts/signal-catalog.json is stale: run `go run ./decision/cmd/catalog > contracts/signal-catalog.json`")
	}
}

func TestCatalogSortedAndVeto(t *testing.T) {
	e, err := Build()
	if err != nil || len(e) < 25 {
		t.Fatalf("entries=%d err=%v", len(e), err)
	}
	for i := 1; i < len(e); i++ {
		if e[i-1].ID >= e[i].ID {
			t.Fatalf("not sorted at %s", e[i].ID)
		}
	}
	veto := map[string]string{}
	for _, x := range e {
		veto[x.ID] = x.Veto
	}
	if veto["l1.agent.verified"] != "allow" || veto["l2.ua.automation_tool"] != "bot" || veto["l1.asn.datacenter"] != "none" {
		t.Fatalf("veto hints: %v", veto)
	}
}
