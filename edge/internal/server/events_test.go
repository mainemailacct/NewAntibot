package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"antibot/decision/engine"
	"antibot/decision/signal"
	"antibot/edge/internal/config"
)

func eventSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	p, err := filepath.Abs("../../../contracts/schemas/decision-event.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	s, err := jsonschema.NewCompiler().Compile(p)
	if err != nil {
		t.Fatalf("compile schema: %v", err)
	}
	return s
}

func TestEventsValidateAgainstSchema(t *testing.T) {
	schema := eventSchema(t)
	e := newEnv(t, nil)
	past := e.now.Add(-1)
	l := baseLink("ok")
	e.putLink(l)
	l2 := baseLink("old")
	l2.ExpiresAt = &past
	e.putLink(l2)
	tp := baseLink("tp")
	tp.Protection.BotAction = "tarpit"
	e.putLink(tp)
	bk := baseLink("bk")
	bk.Protection.BotAction = "block"
	e.putLink(bk)

	rich := func(a engine.Action) func(*signal.RequestContext, engine.Policy) engine.Decision {
		return func(rc *signal.RequestContext, p engine.Policy) engine.Decision {
			rc.Enrich = signal.Enrichment{Country: "CH", ASN: 3303, ASNClass: "residential",
				Device: signal.DeviceInfo{Type: "mobile", OS: "ios", Browser: "safari", BrowserMajor: 18}}
			rc.Attrs["ja4"] = "t13d1516h2_8daaf6152771_02713d6af862"
			return engine.Decision{Action: a, Risk: 61.25, LogOdds: 0.45, Category: signal.CatDatacenter, Degraded: []string{"l1tls"},
				Contributions: []engine.Contribution{{SignalID: "l1.asn.datacenter", Layer: 1, Score: 1, Confidence: .8, Weight: 2, Points: 1.6}},
				Features:      map[string]float64{"l1.asn.datacenter": .8}, EngineVersion: "1.2.3", ChallengeType: engine.ChallengeInvisible}
		}
	}
	for _, a := range []engine.Action{engine.ActionAllow, engine.ActionDeceive, engine.ActionWhitelist, engine.ActionChallenge, engine.ActionBlock} {
		e.eng.fn = rich(a)
		e.get("/ok")
		e.get("/tp")
		e.get("/bk")
	}
	e.eng.fn = decide(engine.ActionAllow)
	e.get("/old")
	e.get("/missing")
	e.get("/ok", func(r *http.Request) { r.Host = "unknown.example" })
	// challenge pass + fail events
	ce := challengeEnv(t)
	tok := getToken(t, ce)
	verify(ce, tok)
	verify(ce, tok)

	evs := append(e.sink.all(), ce.sink.all()...)
	if len(evs) < 12 {
		t.Fatalf("only %d events", len(evs))
	}
	types := map[string]bool{}
	for _, ev := range evs {
		types[ev.EventType+"/"+ev.Outcome] = true
		raw, _ := json.Marshal(ev)
		v, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		if err := schema.Validate(v); err != nil {
			t.Fatalf("event invalid: %v\n%s", err, raw)
		}
		if strings.Contains(string(raw), "198.51.100.7") {
			t.Fatal("raw IP in event")
		}
	}
	for _, want := range []string{"decision/destination", "decision/decoy", "decision/challenge", "decision/tarpit", "decision/block", "decision/expired", "decision/not_found", "challenge_pass/destination", "challenge_fail/decoy"} {
		if !types[want] {
			t.Errorf("missing event kind %s (have %v)", want, types)
		}
	}
}

func TestConnSourceSeam(t *testing.T) {
	e := newEnv(t, func(c *config.Config, o *Options) {
		o.ConnLookup = func(ctx context.Context) (ConnSource, bool) { return fakeConn{}, true }
	})
	e.putLink(baseLink("c"))
	e.get("/c", func(r *http.Request) { r.Header.Set("X-AB-Test-Foo", "1") })
	rc := e.eng.last()
	if rc.TLS == nil || rc.TLS.ServerName != "sni.example" || rc.TCP == nil || rc.H2 == nil {
		t.Fatalf("%+v", rc)
	}
	if len(rc.Headers) != 2 || rc.Headers[0].Name != "Host" || rc.Headers[1].Name != "User-Agent" {
		t.Fatalf("wire-order headers not used / test header not stripped: %+v", rc.Headers)
	}
}

type fakeConn struct{}

func (fakeConn) TLS() *signal.TLSInfo { return &signal.TLSInfo{ServerName: "sni.example"} }
func (fakeConn) TCP() *signal.TCPInfo { return &signal.TCPInfo{Trusted: true} }
func (fakeConn) RequestCapture(r *http.Request) ([]signal.Header, *signal.H2Info) {
	return []signal.Header{{Name: "Host", Value: "localhost"}, {Name: "x-ab-test-foo", Value: "1"}, {Name: "User-Agent", Value: "ua"}},
		&signal.H2Info{PseudoHeaderOrder: []string{":method"}}
}
