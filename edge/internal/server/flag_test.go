package server

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"antibot/decision/engine"
	"antibot/decision/signal"
	"antibot/internal/contract"
)

// botDecision scripts a Risk 95 bot verdict for a client with the given ASN class / privacy / browser.
func botDecision(class string, private bool, browser string) func(*signal.RequestContext, engine.Policy) engine.Decision {
	return func(rc *signal.RequestContext, p engine.Policy) engine.Decision {
		rc.Enrich.ASNClass = signal.ASNClass(class)
		rc.Enrich.IsPrivate = private
		rc.Enrich.Device.Browser = browser
		return engine.Decision{Action: engine.ActionDeceive, Risk: 95, Category: signal.CatAutomationTool, BotAction: p.BotAction}
	}
}

func (e *env) flagKey() string { return contract.FlaggedKey(e.eng.last().IPHash) }

func (e *env) flagged() bool { return e.mr.Exists(e.flagKey()) }

func TestFlagNeverForMobileOrPrivate(t *testing.T) {
	for name, fn := range map[string]func(*signal.RequestContext, engine.Policy) engine.Decision{
		"mobile":  botDecision("mobile", false, "chrome"),
		"private": botDecision("residential", true, "chrome"),
	} {
		e := newEnv(t, nil)
		e.putLink(baseLink("f"))
		e.eng.fn = fn
		for i := 0; i < 4; i++ { // four different bots (new device ids, different UA families)
			b := []string{"chrome", "firefox", "safari", "edge"}[i]
			e.eng.fn = func(rc *signal.RequestContext, p engine.Policy) engine.Decision {
				d := fn(rc, p)
				rc.Enrich.Device.Browser = b
				return d
			}
			e.get("/f")
		}
		time.Sleep(100 * time.Millisecond)
		if e.flagged() {
			t.Fatalf("%s: shared address must never be flagged", name)
		}
	}
}

func TestFlagResidentialNeedsTwoBots(t *testing.T) {
	e := newEnv(t, nil)
	e.putLink(baseLink("f"))
	e.eng.fn = botDecision("residential", false, "chrome")
	// One bot, any number of requests that look like the same device and the same UA family: no flag.
	cookie := e.h.sig.newDeviceID()
	same := func(r *http.Request) { r.AddCookie(&http.Cookie{Name: deviceCookie, Value: cookie}) }
	for i := 0; i < 3; i++ {
		e.get("/f", same)
	}
	time.Sleep(100 * time.Millisecond)
	if e.flagged() {
		t.Fatal("a single bot must not flag a residential address")
	}
	// A second distinct device id (same UA family) corroborates.
	e.get("/f", func(r *http.Request) { r.AddCookie(&http.Cookie{Name: deviceCookie, Value: e.h.sig.newDeviceID()}) })
	eventually(t, e.flagged)
	raw, err := e.mr.Get(e.flagKey())
	if err != nil {
		t.Fatal(err)
	}
	var v flaggedValue
	if err := json.Unmarshal([]byte(raw), &v); err != nil || v.Conf != flagConfShared || v.Class != "shared" {
		t.Fatalf("value %q err %v", raw, err)
	}
	if len(v.Devs) != 2 { // T-055: the flag lists exactly the two bot devices
		t.Fatalf("devs %v, want the 2 bot device ids", v.Devs)
	}
	if v.Devs[0] == "" || v.Devs[0] == v.Devs[1] {
		t.Fatalf("devs %v", v.Devs)
	}
	if ttl := e.mr.TTL(e.flagKey()); ttl <= 23*time.Hour || ttl > 24*time.Hour {
		t.Fatalf("shared flag ttl %v, want 24h", ttl)
	}
}

func TestFlagResidentialTwoUAFamilies(t *testing.T) {
	e := newEnv(t, nil)
	e.putLink(baseLink("f"))
	cookie := e.h.sig.newDeviceID()
	same := func(r *http.Request) { r.AddCookie(&http.Cookie{Name: deviceCookie, Value: cookie}) }
	e.eng.fn = botDecision("residential", false, "chrome")
	e.get("/f", same)
	time.Sleep(50 * time.Millisecond)
	if e.flagged() {
		t.Fatal("one family: no flag")
	}
	e.eng.fn = botDecision("residential", false, "firefox")
	e.get("/f", same)
	eventually(t, e.flagged)
}

func TestFlagDatacenterUnchanged(t *testing.T) {
	for _, class := range []string{"datacenter", "hosting"} {
		e := newEnv(t, nil)
		e.putLink(baseLink("f"))
		e.eng.fn = botDecision(class, false, "chrome")
		e.get("/f")
		eventually(t, e.flagged)
		if ttl := e.mr.TTL(e.flagKey()); ttl < 6*24*time.Hour {
			t.Fatalf("%s ttl %v, want 7d", class, ttl)
		}
		raw, _ := e.mr.Get(e.flagKey())
		var v flaggedValue
		_ = json.Unmarshal([]byte(raw), &v)
		if v.Conf != 0 {
			t.Fatalf("%s: datacenter flags keep the default confidence", class)
		}
	}
}
