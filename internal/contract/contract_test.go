package contract

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func roundTrip(t *testing.T, glob string, newVal func() any) {
	t.Helper()
	files, err := filepath.Glob(glob)
	if err != nil || len(files) == 0 {
		t.Fatalf("no examples for %s (%v)", glob, err)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		v := newVal()
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(v); err != nil {
			t.Fatalf("%s: decode: %v", f, err)
		}
		enc, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		var a, b any
		if err := json.Unmarshal(raw, &a); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(enc, &b); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(a, b) {
			t.Errorf("%s: round trip differs\n got: %s\nwant: %s", f, enc, raw)
		}
	}
}

func TestLinkConfigRoundTrip(t *testing.T) {
	roundTrip(t, "../../contracts/schemas/examples/link-config.*.json", func() any { return new(LinkConfig) })
}

func TestDecisionEventRoundTrip(t *testing.T) {
	roundTrip(t, "../../contracts/schemas/examples/decision-event.*.json", func() any { return new(DecisionEvent) })
}

func TestKeys(t *testing.T) {
	cases := map[string]string{
		LinkKey("Go.Brand.Example", "x"): "ab:link:go.brand.example:x",
		LinkKey("", "x"):                 "ab:link:_default:x",
		LinkKey(DefaultHostKey, "x"):     "ab:link:_default:x",
		LinkIDKey("id1"):                 "ab:linkid:id1",
		ClicksKey("id1"):                 "ab:link:clicks:id1",
		DomainKey("A.com"):               "ab:domain:a.com",
		FlaggedKey("h"):                  "ab:ip:flagged:h",
		ChallengeNonceKey("n"):           "ab:chal:used:n",
	}
	for got, want := range cases {
		if got != want {
			t.Errorf("got %q want %q", got, want)
		}
	}
	if DecisionSubject != "ab.events.decision.v1" || EventsStream != "AB_EVENTS" {
		t.Fatal("constants")
	}
}

func TestConfigEventAndDomain(t *testing.T) {
	var ev ConfigEvent
	if err := json.Unmarshal([]byte(`{"type":"link.upsert","host":"_default","slug":"a","linkId":"l"}`), &ev); err != nil {
		t.Fatal(err)
	}
	if ev.Type != EventLinkUpsert || ev.LinkID != "l" {
		t.Fatalf("%+v", ev)
	}
	var d DomainConfig
	if err := json.Unmarshal([]byte(`{"orgId":"o","verified":true,"defaultDecoyUrl":null}`), &d); err != nil || !d.Verified || d.DefaultDecoyURL != nil {
		t.Fatalf("%+v %v", d, err)
	}
}

func TestWhitelistSetKey(t *testing.T) {
	if got := WhitelistSetKey("org-1"); got != "ab:whitelist:cidrs:org-1" {
		t.Fatal(got)
	}
	if WhitelistSetKey(GlobalOrgID) != "ab:whitelist:cidrs:_global" {
		t.Fatal("global key")
	}
}
