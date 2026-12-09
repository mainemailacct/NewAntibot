package server

import (
	"reflect"
	"testing"

	"antibot/decision/engine"
	"antibot/decision/signal"
	"antibot/internal/contract"
)

// verifiedAgent is a scripted decision for a verified crawler / link-preview bot (l1.agent.verified VetoAllow).
func verifiedAgent(rc *signal.RequestContext, p engine.Policy) engine.Decision {
	return engine.Decision{
		RequestID: rc.RequestID, Action: engine.ActionAllow, Risk: 5, BotAction: p.BotAction,
		Category: signal.CatVerifiedAgent, VetoedBy: "l1.agent.verified", EngineVersion: "fake",
	}
}

// With cloaking on and no HTML the verified agent sees the byte-identical unknown-slug 404.
func TestCloakVerifiedAgentNotFound(t *testing.T) {
	e := newEnv(t, func(c *configT, _ *Options) { c.CloakVerifiedAgents = true })
	e.putLink(baseLink("cl"))
	e.eng.fn = verifiedAgent

	unknown := e.get("/does-not-exist")
	r := e.get("/cl")
	if r.Code != 404 || r.Code != unknown.Code {
		t.Fatalf("status %d vs %d", r.Code, unknown.Code)
	}
	if !reflect.DeepEqual(r.Header(), unknown.Header()) {
		t.Fatalf("headers differ:\n%v\n%v", r.Header(), unknown.Header())
	}
	if body(r) != body(unknown) {
		t.Fatal("bodies differ")
	}
	ev := e.sink.last(t)
	if ev.Action != "BLOCK" || ev.Outcome != contract.OutcomeCloaked {
		t.Fatalf("%+v", ev)
	}
	if !ev.VerifiedAgent {
		t.Fatal("event must keep the verified-agent flag")
	}
}

// With cloaking on and a set HTML page the verified agent sees that page at 200.
func TestCloakVerifiedAgentHTML(t *testing.T) {
	const page = "<!doctype html><html><body><h1>Nothing to see here</h1></body></html>"
	e := newEnv(t, func(c *configT, _ *Options) {
		c.CloakVerifiedAgents, c.CloakHTML = true, page
	})
	e.putLink(baseLink("ch"))
	e.eng.fn = verifiedAgent

	r := e.get("/ch")
	if r.Code != 200 {
		t.Fatalf("status %d", r.Code)
	}
	if ct := r.Header().Get("Content-Type"); ct != "text/html; charset=utf-8" {
		t.Fatalf("content-type %q", ct)
	}
	if r.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("cache-control %q", r.Header().Get("Cache-Control"))
	}
	if body(r) != page {
		t.Fatalf("body %q", body(r))
	}
	ev := e.sink.last(t)
	if ev.Action != "BLOCK" || ev.Outcome != contract.OutcomeCloaked {
		t.Fatalf("%+v", ev)
	}
}

// Cloaking off keeps the old behaviour: the verified agent reaches the destination.
func TestCloakOffPassesVerifiedAgent(t *testing.T) {
	e := newEnv(t, nil)
	e.putLink(baseLink("co"))
	e.eng.fn = verifiedAgent

	r := e.get("/co")
	if r.Code != 302 || r.Header().Get("Location") == "" {
		t.Fatalf("status %d loc %q", r.Code, r.Header().Get("Location"))
	}
	ev := e.sink.last(t)
	if ev.Action != "ALLOW" || ev.Outcome != "destination" {
		t.Fatalf("%+v", ev)
	}
}

// Cloaking affects only verified agents: humans reach the destination and unverified bots keep the bot action.
func TestCloakLeavesHumansAndBotsAlone(t *testing.T) {
	e := newEnv(t, func(c *configT, _ *Options) { c.CloakVerifiedAgents = true })
	e.putLink(baseLink("mh"))
	e.putLink(baseLink("mb"))

	e.eng.fn = decide(engine.ActionAllow) // human: no verified-agent category
	if r := e.get("/mh"); r.Code != 302 {
		t.Fatalf("human status %d", r.Code)
	}

	e.eng.fn = decide(engine.ActionDeceive) // bot: decoy, not the cloak page
	if r := e.get("/mb"); r.Code != 302 || r.Header().Get("Set-Cookie") == "" {
		t.Fatalf("bot status %d", r.Code)
	}
}
