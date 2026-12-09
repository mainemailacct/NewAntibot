package server

import (
	"antibot/edge/internal/config"
	"context"
	"encoding/json"
	"errors"
	"github.com/redis/go-redis/v9"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"antibot/decision/engine"
	"antibot/decision/signal"
	"antibot/internal/contract"
)

const wantDest = "https://shop.example.com/p?aff=123&utm=1"

func TestCollectHappyPath(t *testing.T) {
	e := newSensorEnv(t, nil)
	e.putLink(baseLink("sl"))
	e.phased(engine.ActionAllow, engine.ActionAllow)
	p := e.loadPage(t, "/sl?utm=1", func(r *http.Request) {
		r.Header.Set("Accept-Language", "de-CH")
		r.Header.Set("User-Agent", "UA-under-test")
		r.Header.Set("Sec-CH-UA-Platform", `"Windows"`)
	})
	if rec := e.fetchJS(p, ""); rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	res := e.collect(t, p, samplePayload(t))
	if res.rec.Code != 200 || res.U != wantDest {
		t.Fatalf("%d %q", res.rec.Code, res.U)
	}
	if res.clr == nil || !res.clr.HttpOnly || !res.clr.Secure || res.clr.MaxAge != 1800 {
		t.Fatalf("clearance %+v", res.clr)
	}
	rc := e.sensorRC()
	if rc == nil || rc.Phase != signal.PhaseSensor || rc.Sensor == nil || rc.Sensor.Build != "b1a2c3" {
		t.Fatalf("sensor rc %+v", rc)
	}
	a := rc.Attrs
	if a["sensor_status"] != "ok" || a["subres_js"] != "seen" || a["cookie_persisted"] != "1" || a["ip_changed"] != "0" {
		t.Fatalf("attrs %v", a)
	}
	wantDH := signal.DeviceHash(e.cfg.FPHashKey, rc.Sensor)
	if a["device_hash"] != wantDH || len(wantDH) != 32 {
		t.Fatalf("device_hash %q want %q", a["device_hash"], wantDH)
	}
	if a["device_id"] != p.dev.Value {
		t.Fatal("device id not restored")
	}
	if _, ok := a["ja4_sensor"]; ok {
		t.Fatal("no TLS on the test request, ja4_sensor must be absent")
	}
	if rc.UserAgent != "UA-under-test" || rc.Enrich.Country != "CH" || rc.Enrich.Device.Type != "mobile" {
		t.Fatalf("restore: ua=%q enrich=%+v", rc.UserAgent, rc.Enrich)
	}
	var hdr []string
	for _, h := range rc.Headers {
		hdr = append(hdr, h.Name+"="+h.Value)
	}
	if got := strings.Join(hdr, ";"); got != `user-agent=UA-under-test;accept-language=de-CH;sec-ch-ua-platform="Windows"` {
		t.Fatalf("headers %s", got)
	}
	if len(rc.Prior) != 1 || rc.Prior[0].ID != "l1.asn.datacenter" || rc.Prior[0].Layer != signal.LayerNetwork || rc.Prior[0].Score != .5 || rc.Prior[0].Confidence != .8 {
		t.Fatalf("prior %+v", rc.Prior)
	}
	if rc.OrgID != "org-1" || rc.LinkID != "link-sl" {
		t.Fatalf("org/link %s %s", rc.OrgID, rc.LinkID)
	}
	// events: same request id, two phases
	evs := e.eventsFor(rc.RequestID)
	if len(evs) != 2 {
		t.Fatalf("events %d", len(evs))
	}
	req, sen := evs[0], evs[1]
	if req.Phase != "request" || req.Outcome != "sensor" || req.EventType != "decision" {
		t.Fatalf("req event %+v", req)
	}
	if sen.Phase != "sensor" || sen.EventType != "challenge_pass" || sen.Action != "ALLOW" || sen.Outcome != "destination" || !sen.IsHuman ||
		sen.DeviceHash != wantDH || sen.SensorMS != 143 || sen.SensorBuild != "b1a2c3" || sen.DestHost != "shop.example.com" {
		t.Fatalf("sensor event %+v", sen)
	}
	if strings.Contains(mustJSON(sen), "203.0.113.7") {
		t.Fatal("raw IP in event")
	}
	// snapshot consumed, click counted, device observed as human
	if _, err := e.mr.Get(contract.SensorSnapshotKey(e.tid(t, p.ticket))); err == nil {
		t.Fatal("snapshot not consumed")
	}
	eventually(t, func() bool { v, _ := e.mr.Get(contract.ClicksKey("link-sl")); return v == "1" })
	eventually(t, func() bool { return len(e.obs.all()) == 1 })
	if o := e.obs.all()[0]; o.dh != wantDH || o.iph != rc.IPHash || o.verdict != "human" {
		t.Fatalf("observer %+v", o)
	}
	// dev ring buffer carries the new fields
	rec := e.get("/__ab/dev/decisions?slug=sl&limit=5")
	var ring []devDecision
	if err := json.Unmarshal([]byte(body(rec)), &ring); err != nil || len(ring) != 2 || ring[0].Phase != "sensor" || ring[0].DeviceHash != wantDH || ring[0].SensorMS != 143 ||
		ring[0].RequestID != ring[1].RequestID || ring[1].Phase != "request" {
		t.Fatalf("ring %v %+v", err, ring)
	}
	// the clearance works on the next navigation
	if rec := e.get("/sl", func(r *http.Request) { r.AddCookie(res.clr); r.AddCookie(p.dev) }); rec.Code != 302 {
		t.Fatalf("fast path %d", rec.Code)
	}
}

func mustJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

func TestCollectTargetingAndParams(t *testing.T) {
	e := newSensorEnv(t, nil)
	l := baseLink("sl")
	l.Targeting = []contract.TargetingRule{{ID: "r1", Priority: 10, Match: contract.TargetMatch{Countries: []string{"CH"}, Devices: []string{"mobile"}, OS: []string{"ios"}}, DestinationURL: "https://apps.apple.com/app?x=1"}}
	l.AppendParams = map[string]string{"utm_source": "ab", "utm": "fromlink"}
	l.ParamMode = contract.ParamDestinationWins
	e.putLink(l)
	e.phased(engine.ActionAllow, engine.ActionAllow)
	p := e.loadPage(t, "/sl?utm=1&aff=999")
	res := e.collect(t, p, samplePayload(t))
	if !strings.HasPrefix(res.U, "https://apps.apple.com/app?") || !strings.Contains(res.U, "x=1") || !strings.Contains(res.U, "utm=1") {
		t.Fatalf("targeted dest %q", res.U)
	}
	if ev := e.sink.last(t); ev.Outcome != "targeted" || ev.EventType != "challenge_pass" {
		t.Fatalf("%+v", ev)
	}
	// destination_wins: params already in the destination are never overwritten
	l2 := baseLink("sl2")
	e.putLink(l2)
	p2 := e.loadPage(t, "/sl2?aff=999&utm=7")
	r2 := e.collect(t, p2, samplePayload(t))
	if !strings.Contains(r2.U, "aff=123") || strings.Contains(r2.U, "aff=999") || !strings.Contains(r2.U, "utm=7") {
		t.Fatalf("params %q", r2.U)
	}
	// geofence
	l3 := baseLink("sl3")
	l3.GeoFence = &contract.GeoFence{Mode: "deny", Countries: []string{"CH"}}
	e.putLink(l3)
	p3 := e.loadPage(t, "/sl3")
	r3 := e.collect(t, p3, samplePayload(t))
	if r3.U != "https://decoy.example/" {
		t.Fatalf("geofence %q", r3.U)
	}
	if ev := e.sink.last(t); ev.Outcome != "geofenced" {
		t.Fatalf("%+v", ev)
	}
}

func TestCollectActionMapping(t *testing.T) {
	cases := []struct {
		name    string
		sens    engine.Action
		bot     string
		wantDst bool
		evType  string
		action  string
		verdict string
	}{
		{"allow", engine.ActionAllow, "decoy", true, "challenge_pass", "ALLOW", "human"},
		{"whitelist", engine.ActionWhitelist, "decoy", true, "challenge_pass", "WHITELIST", "human"},
		{"challenge fails open", engine.ActionChallenge, "decoy", true, "challenge_pass", "ALLOW", "unknown"},
		{"deceive", engine.ActionDeceive, "decoy", false, "challenge_fail", "DECEIVE", "bot"},
		{"block+tarpit never tarpits", engine.ActionBlock, "tarpit", false, "challenge_fail", "BLOCK", "bot"},
		{"block+403 never 403", engine.ActionBlock, "block", false, "challenge_fail", "BLOCK", "bot"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newSensorEnv(t, nil)
			l := baseLink("sl")
			l.Protection.BotAction = c.bot
			e.putLink(l)
			e.phased(engine.ActionAllow, c.sens)
			p := e.loadPage(t, "/sl?utm=1")
			res := e.collect(t, p, samplePayload(t))
			if res.rec.Code != 200 {
				t.Fatalf("status %d", res.rec.Code)
			}
			if c.wantDst != (res.U == wantDest) || (!c.wantDst && res.U != "https://decoy.example/") {
				t.Fatalf("u=%q", res.U)
			}
			if (res.clr != nil) != c.wantDst {
				t.Fatalf("clearance presence %v", res.clr != nil)
			}
			ev := e.sink.last(t)
			if ev.EventType != c.evType || ev.Action != c.action || ev.Phase != "sensor" || (c.evType == "challenge_fail" && ev.IsHuman) || (c.evType == "challenge_pass" && !ev.IsHuman) {
				t.Fatalf("%+v", ev)
			}
			eventually(t, func() bool { return len(e.obs.all()) == 1 })
			if v := e.obs.all()[0].verdict; v != c.verdict {
				t.Fatalf("verdict %s want %s", v, c.verdict)
			}
		})
	}
}

func TestCollectReplay(t *testing.T) {
	e := newSensorEnv(t, nil)
	e.putLink(baseLink("sl"))
	e.phased(engine.ActionAllow, engine.ActionAllow)
	p := e.loadPage(t, "/sl?utm=1")
	env := e.envelope(t, p.ticket, samplePayload(t))
	cookie := func(r *http.Request) { r.AddCookie(p.dev) }
	if r := e.collectRaw(env, cookie); r.U != wantDest {
		t.Fatalf("first %q", r.U)
	}
	r2 := e.collectRaw(env, cookie)
	if r2.U != "https://decoy.example/" || r2.clr != nil {
		t.Fatalf("replay %q", r2.U)
	}
	rc := e.sensorRC()
	if rc.Attrs["sensor_status"] != "invalid" || rc.Sensor != nil {
		t.Fatalf("attrs %v", rc.Attrs)
	}
	ev := e.sink.last(t)
	if ev.EventType != "challenge_fail" || ev.Phase != "sensor" || ev.RequestID == "" {
		t.Fatalf("%+v", ev)
	}
}

func TestCollectExpiredTicket(t *testing.T) {
	e := newSensorEnv(t, nil)
	e.putLink(baseLink("sl"))
	e.phased(engine.ActionAllow, engine.ActionAllow)
	p := e.loadPage(t, "/sl?utm=1")
	env := e.envelope(t, p.ticket, samplePayload(t))
	e.advance(contract.TicketTTL + time.Second)
	r := e.collectRaw(env, func(r *http.Request) { r.AddCookie(p.dev) })
	if r.U != "https://decoy.example/" {
		t.Fatalf("expired accepted: %q", r.U)
	}
	if e.sensorRC().Attrs["sensor_status"] != "invalid" {
		t.Fatal("status")
	}
	// the snapshot is consumed even for an expired ticket
	if _, err := e.mr.Get(contract.SensorSnapshotKey(e.tid2(t, p.ticket))); err == nil {
		t.Fatal("snapshot left behind")
	}
}

// tid2 reads the tid ignoring expiry.
func (e *sensorEnv) tid2(t *testing.T, ticket string) string {
	tk, err := contract.VerifyTicket(e.cfg.TokenKey, ticket, time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	return tk.TID
}

func TestCollectIPChange(t *testing.T) {
	e := newSensorEnv(t, nil)
	e.putLink(baseLink("sl"))
	e.phased(engine.ActionAllow, engine.ActionAllow)
	p := e.loadPage(t, "/sl?utm=1")
	r := e.collect(t, p, samplePayload(t), func(r *http.Request) { r.RemoteAddr = "203.0.113.55:9999" })
	if r.U != wantDest {
		t.Fatalf("ip change is not a failure: %q", r.U)
	}
	rc := e.sensorRC()
	if rc.Attrs["ip_changed"] != "1" || rc.Attrs["sensor_status"] != "ok" {
		t.Fatalf("attrs %v", rc.Attrs)
	}
	// the clearance is bound to the collect request's IP, so it is valid there only
	if e.sink.last(t).IPHash == "" {
		t.Fatal("ip hash")
	}
}

func TestCollectCookieAndScriptFacts(t *testing.T) {
	e := newSensorEnv(t, nil)
	e.putLink(baseLink("sl"))
	e.phased(engine.ActionAllow, engine.ActionAllow)

	// cookie missing + script never fetched
	p := e.loadPage(t, "/sl?utm=1")
	env := e.envelope(t, p.ticket, samplePayload(t))
	r := e.collectRaw(env) // no cookie at all
	if r.U != wantDest {
		t.Fatalf("%q", r.U)
	}
	a := e.sensorRC().Attrs
	if a["cookie_persisted"] != "0" || a["subres_js"] != "missing" || a["device_id"] != p.dev.Value {
		t.Fatalf("attrs %v", a)
	}

	// invalid cookie value counts as not persisted
	p = e.loadPage(t, "/sl?utm=1")
	e.collectRaw(e.envelope(t, p.ticket, samplePayload(t)), func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "__ab_id", Value: "forged.value"}) })
	if e.sensorRC().Attrs["cookie_persisted"] != "0" {
		t.Fatal("forged cookie accepted")
	}

	// script fetched via a 304 revalidation counts as seen
	p = e.loadPage(t, "/sl?utm=1")
	rec := e.fetchJS(p, "")
	e.fetchJS(p, rec.Header().Get("ETag"))
	e.collect(t, p, samplePayload(t))
	a = e.sensorRC().Attrs
	if a["cookie_persisted"] != "1" || a["subres_js"] != "seen" {
		t.Fatalf("attrs %v", a)
	}

	// marker expired (120 s) -> missing again
	p = e.loadPage(t, "/sl?utm=1")
	e.fetchJS(p, "")
	e.mr.FastForward(contract.SensorJSTTL + time.Second)
	e.collect(t, p, samplePayload(t))
	if e.sensorRC().Attrs["subres_js"] != "missing" {
		t.Fatal("expired marker still seen")
	}
}

func TestNoJS(t *testing.T) {
	for _, tc := range []struct{ name, extra, status string }{{"nojs", "", "nojs"}, {"error", "&e=1", "error"}} {
		t.Run(tc.name, func(t *testing.T) {
			e := newSensorEnv(t, nil)
			e.putLink(baseLink("sl"))
			e.phased(engine.ActionAllow, engine.ActionAllow)
			p := e.loadPage(t, "/sl?utm=1")
			rec := e.get("/__ab/s/nojs?t="+p.ticket+tc.extra, func(r *http.Request) { r.AddCookie(p.dev) })
			if rec.Code != 302 || rec.Header().Get("Location") != wantDest || cookieOf(rec, "__ab_clr") == nil {
				t.Fatalf("%d %q", rec.Code, rec.Header().Get("Location"))
			}
			rc := e.sensorRC()
			if rc.Sensor != nil || rc.Attrs["sensor_status"] != tc.status || rc.Attrs["subres_js"] != "missing" || rc.Phase != signal.PhaseSensor {
				t.Fatalf("attrs %v sensor=%v", rc.Attrs, rc.Sensor)
			}
			ev := e.sink.last(t)
			if ev.Phase != "sensor" || ev.EventType != "challenge_pass" || ev.DeviceHash != "" {
				t.Fatalf("%+v", ev)
			}
			// device history is never fed without a device hash
			time.Sleep(20 * time.Millisecond)
			if n := len(e.obs.all()); n != 0 {
				t.Fatalf("observer calls %d", n)
			}
			// replay of the nojs link is a decoy
			rec = e.get("/__ab/s/nojs?t="+p.ticket, func(r *http.Request) { r.AddCookie(p.dev) })
			if rec.Code != 302 || rec.Header().Get("Location") != "https://decoy.example/" {
				t.Fatalf("replay %d %q", rec.Code, rec.Header().Get("Location"))
			}
		})
	}
	e := newSensorEnv(t, nil)
	if rec := e.get("/__ab/s/nojs"); rec.Header().Get("Location") != "https://decoy.example/" {
		t.Fatalf("missing ticket: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if rec := e.post("/__ab/s/nojs", ""); rec.Code != 405 {
		t.Fatalf("%d", rec.Code)
	}
}

func TestCollectInvalidInputs(t *testing.T) {
	const decoy = "https://decoy.example/"
	setup := func(t *testing.T) (*sensorEnv, *page) {
		e := newSensorEnv(t, nil)
		e.putLink(baseLink("sl"))
		// an engine that would happily ALLOW everything: invalid input must still never reach the destination
		e.phased(engine.ActionAllow, engine.ActionAllow)
		return e, e.loadPage(t, "/sl?utm=1")
	}
	t.Run("not json", func(t *testing.T) {
		e, _ := setup(t)
		if r := e.collectRaw("{nope"); r.rec.Code != 200 || r.U != decoy {
			t.Fatalf("%d %q", r.rec.Code, r.U)
		}
	})
	t.Run("forged ticket signature", func(t *testing.T) {
		e, p := setup(t)
		bad := p.ticket[:len(p.ticket)-3] + "AAA"
		if r := e.collectRaw(`{"v":1,"t":"` + bad + `","iv":"AAAAAAAAAAAAAAAA","ct":"AAAA"}`); r.U != decoy {
			t.Fatalf("%q", r.U)
		}
		if e.countSensorCalls() != 0 {
			t.Fatal("engine called for an unattributable request")
		}
	})
	t.Run("ticket signed with another key", func(t *testing.T) {
		e, _ := setup(t)
		tk, _ := contract.SignTicket([]byte("another-key-0123456789"), contract.Ticket{TID: "abc", RID: "r", LID: "link-sl", IPH: "x", Exp: e.now.Add(time.Minute).Unix()})
		if r := e.collectRaw(`{"v":1,"t":"` + tk + `","iv":"AAAAAAAAAAAAAAAA","ct":"AAAA"}`); r.U != decoy {
			t.Fatalf("%q", r.U)
		}
	})
	t.Run("tampered ciphertext", func(t *testing.T) {
		e, p := setup(t)
		var env contract.SensorEnvelope
		_ = json.Unmarshal([]byte(e.envelope(t, p.ticket, samplePayload(t))), &env)
		ct := []byte(env.CT)
		if ct[3] == 'A' {
			ct[3] = 'B'
		} else {
			ct[3] = 'A'
		}
		env.CT = string(ct)
		b, _ := json.Marshal(env)
		r := e.collectRaw(string(b), func(r *http.Request) { r.AddCookie(p.dev) })
		if r.U != decoy || r.clr != nil {
			t.Fatalf("%q", r.U)
		}
		if e.sensorRC().Attrs["sensor_status"] != "invalid" {
			t.Fatal("engine must decide on sensor_status=invalid")
		}
		if ev := e.sink.last(t); ev.EventType != "challenge_fail" || ev.Action != "DECEIVE" || ev.Phase != "sensor" {
			t.Fatalf("%+v", ev)
		}
	})
	t.Run("encrypted for another ticket (wrong AAD)", func(t *testing.T) {
		e, p := setup(t)
		p2 := e.loadPage(t, "/sl?utm=1")
		other := e.envelope(t, p2.ticket, samplePayload(t))
		var env contract.SensorEnvelope
		_ = json.Unmarshal([]byte(other), &env)
		env.T = p.ticket
		b, _ := json.Marshal(env)
		if r := e.collectRaw(string(b)); r.U != decoy {
			t.Fatalf("%q", r.U)
		}
	})
	t.Run("payload not json / wrong shape", func(t *testing.T) {
		for _, payload := range []string{`not json`, `[]`, `{"v":7}`, `{"dur":-5}`, `{"build":"b 1"}`, `{"l3":{"autoGlobals":` + manyStrings(100) + `}}`,
			`{"l4":{"webgl":{"renderer":"` + strings.Repeat("x", 2000) + `"}}}`, `{"l5":{"rtt":[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17]}}`,
			`{"l4":{"webrtc":{"publicIps":["1.1.1.1","1.1.1.1","1.1.1.1","1.1.1.1","1.1.1.1","1.1.1.1","1.1.1.1","1.1.1.1","1.1.1.1"]}}}`} {
			e, p := setup(t)
			if r := e.collect(t, p, payload); r.U != decoy {
				t.Fatalf("payload %.40s accepted: %q", payload, r.U)
			}
		}
	})
	t.Run("oversized body", func(t *testing.T) {
		e, p := setup(t)
		big := `{"v":1,"t":"` + p.ticket + `","pad":"` + strings.Repeat("a", contract.MaxEnvelopeBytes) + `"}`
		if r := e.collectRaw(big); r.U != decoy {
			t.Fatalf("%q", r.U)
		}
	})
	t.Run("oversized payload", func(t *testing.T) {
		e, p := setup(t)
		if r := e.collect(t, p, `{"err":["`+strings.Repeat("a", contract.MaxPayloadBytes)+`"]}`); r.U != decoy {
			t.Fatalf("%q", r.U)
		}
	})
	t.Run("wrong version and unknown enc", func(t *testing.T) {
		e, p := setup(t)
		if r := e.collectRaw(`{"v":2,"t":"` + p.ticket + `","enc":"none","p":{}}`); r.U != decoy {
			t.Fatalf("%q", r.U)
		}
		p = e.loadPage(t, "/sl")
		if r := e.collectRaw(`{"v":1,"t":"` + p.ticket + `","enc":"rot13","p":{}}`); r.U != decoy {
			t.Fatalf("%q", r.U)
		}
	})
	t.Run("link deleted meanwhile", func(t *testing.T) {
		e, p := setup(t)
		e.mr.Del(contract.LinkIDKey("link-sl"))
		e.mr.Del(contract.LinkKey("_default", "sl"))
		time.Sleep(5 * time.Millisecond)
		if r := e.collect(t, p, samplePayload(t)); r.U != decoy || r.rec.Code != 200 {
			t.Fatalf("%d %q", r.rec.Code, r.U)
		}
	})
	t.Run("link paused meanwhile", func(t *testing.T) {
		e, p := setup(t)
		l := baseLink("sl")
		l.Status = "paused"
		e.putLink(l)
		time.Sleep(5 * time.Millisecond)
		if r := e.collect(t, p, samplePayload(t)); r.U != decoy {
			t.Fatalf("%q", r.U)
		}
	})
	t.Run("wrong method", func(t *testing.T) {
		e, _ := setup(t)
		if rec := e.get("/__ab/s/collect"); rec.Code != 405 {
			t.Fatalf("%d", rec.Code)
		}
	})
}

func manyStrings(n int) string {
	var sb strings.Builder
	sb.WriteByte('[')
	for i := 0; i < n; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(`"g"`)
	}
	sb.WriteByte(']')
	return sb.String()
}

func TestCollectNoWebCrypto(t *testing.T) {
	e := newSensorEnv(t, nil)
	e.putLink(baseLink("sl"))
	e.phased(engine.ActionAllow, engine.ActionAllow)
	p := e.loadPage(t, "/sl?utm=1")
	raw := `{"v":1,"t":"` + p.ticket + `","enc":"none","p":` + samplePayload(t) + `}`
	r := e.collectRaw(raw, func(r *http.Request) { r.AddCookie(p.dev) })
	if r.U != wantDest {
		t.Fatalf("%q", r.U)
	}
	rc := e.sensorRC()
	if rc.Attrs["sensor_status"] != "no_webcrypto" || rc.Sensor == nil || rc.Sensor.Build != "b1a2c3" {
		t.Fatalf("attrs %v sensor %v", rc.Attrs, rc.Sensor)
	}
}

func TestCollectSensorWithoutFingerprintHasNoDeviceHash(t *testing.T) {
	e := newSensorEnv(t, nil)
	e.putLink(baseLink("sl"))
	e.phased(engine.ActionAllow, engine.ActionAllow)
	p := e.loadPage(t, "/sl")
	e.collect(t, p, `{"v":1,"build":"b1","dur":10,"l3":{"webdriver":false}}`)
	if _, ok := e.sensorRC().Attrs["device_hash"]; ok {
		t.Fatal("device hash from an empty fingerprint would be shared by everyone")
	}
}

func TestCollectEngineSeesBotVetoOnInvalid(t *testing.T) {
	// the engine, not the edge, decides invalid -> DECEIVE (l3.sensor.invalid is VetoBot in the real collector)
	e := newSensorEnv(t, nil)
	e.putLink(baseLink("sl"))
	e.eng.fn = func(rc *signal.RequestContext, p engine.Policy) engine.Decision {
		if rc.Phase == signal.PhaseSensor && rc.Attrs["sensor_status"] == "invalid" {
			rc.Enrich.ASNClass = "datacenter"
			return engine.Decision{Action: engine.ActionDeceive, Risk: 97, VetoedBy: "l3.sensor.invalid", Category: signal.CatAutomationTool,
				Contributions: []engine.Contribution{{SignalID: "l3.sensor.invalid", Layer: signal.LayerBrowser, Points: 9}}}
		}
		return engine.Decision{Action: engine.ActionAllow}
	}
	p := e.loadPage(t, "/sl?utm=1")
	r := e.collectRaw(`{"v":1,"t":"` + p.ticket + `","iv":"AAAAAAAAAAAAAAAA","ct":"AAAAAAAAAAAAAAAAAAAAAAAA"}`)
	if r.U != "https://decoy.example/" {
		t.Fatalf("%q", r.U)
	}
	ev := e.sink.last(t)
	if ev.Risk != 97 || ev.Action != "DECEIVE" || ev.EventType != "challenge_fail" || len(ev.Signals) != 1 {
		t.Fatalf("%+v", ev)
	}
	// risk >= 90 flags the IP hash like in M1
	eventually(t, func() bool { _, err := e.mr.Get(contract.FlaggedKey(ev.IPHash)); return err == nil })
}

func TestCollectPublishesMetrics(t *testing.T) {
	e := newSensorEnv(t, nil)
	e.putLink(baseLink("sl"))
	e.phased(engine.ActionAllow, engine.ActionAllow)
	p := e.loadPage(t, "/sl")
	e.collect(t, p, samplePayload(t))
	e.collectRaw("{nope")
	mf, err := e.h.metrics.Reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range mf {
		got[f.GetName()] = true
		if f.GetName() == "ab_sensor_collect_total" {
			res := map[string]float64{}
			for _, m := range f.Metric {
				res[m.Label[0].GetValue()] = m.Counter.GetValue()
			}
			if res["ok"] != 1 || res["bad_envelope"] != 1 {
				t.Fatalf("results %v", res)
			}
		}
	}
	for _, n := range []string{"ab_sensor_pages_total", "ab_sensor_collect_total", "ab_sensor_collect_seconds", "ab_sensor_roundtrip_seconds"} {
		if !got[n] {
			t.Errorf("metric %s missing", n)
		}
	}
	e.h.metrics.Request("ok")
}

// Fix 7: a payload missing any of canvas.h / webgl.renderer / fonts.h has no device identity.
func TestCollectPartialFingerprintHasNoDeviceHash(t *testing.T) {
	for name, l4 := range map[string]string{
		"no-fonts":  `{"canvas":{"h":"aa"},"webgl":{"renderer":"r"}}`,
		"no-canvas": `{"webgl":{"renderer":"r"},"fonts":{"h":"ff"}}`,
		"no-webgl":  `{"canvas":{"h":"aa"},"fonts":{"h":"ff"},"audio":{"h":"x"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			e := newSensorEnv(t, nil)
			e.putLink(baseLink("sl"))
			e.phased(engine.ActionAllow, engine.ActionAllow)
			p := e.loadPage(t, "/sl")
			e.collect(t, p, `{"v":1,"build":"b1","dur":10,"l4":`+l4+`}`)
			if v, ok := e.sensorRC().Attrs["device_hash"]; ok {
				t.Fatalf("partial fingerprint produced device hash %q", v)
			}
			if ev := e.sink.last(t); ev.DeviceHash != "" {
				t.Fatalf("event device_hash %q", ev.DeviceHash)
			}
		})
	}
}

// failGetDel makes GETDEL (the snapshot read) fail like a transient Redis outage.
type failGetDel struct{ on *bool }

func (failGetDel) DialHook(next redis.DialHook) redis.DialHook { return next }
func (f failGetDel) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		if *f.on && strings.EqualFold(cmd.Name(), "getdel") {
			return errors.New("LOADING simulated redis outage")
		}
		return next(ctx, cmd)
	}
}
func (failGetDel) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

// Fix 1: a Redis read error (not a missing/consumed snapshot) degrades instead of decoying.
func TestCollectSnapshotReadErrorDegrades(t *testing.T) {
	for _, tc := range []struct {
		name        string
		risk        float64
		wantVerdict string
	}{
		{"low-risk", 10, "unknown"},
		{"near-challenge", 35, "unknown"}, // 6.2: degraded and Risk >= Challenge-15 -> CHALLENGE -> fail open
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newSensorEnv(t, nil)
			e.putLink(baseLink("sl"))
			e.phased(engine.ActionAllow, engine.ActionAllow)
			base := e.eng.fn
			e.eng.fn = func(rc *signal.RequestContext, p engine.Policy) engine.Decision {
				d := base(rc, p)
				if rc.Phase == signal.PhaseSensor {
					d.Risk = tc.risk
					d.Action = engine.ActionAllow
					if tc.risk >= 45 {
						d.Action = engine.ActionChallenge
					}
				}
				return d
			}
			p := e.loadPage(t, "/sl?utm=1")
			on := true
			e.rdb.AddHook(failGetDel{&on})
			res := e.collect(t, p, samplePayload(t))
			if res.U != "https://shop.example.com/p?aff=123" { // query string lived in the lost snapshot
				t.Fatalf("degraded collect must reach the destination, got %q", res.U)
			}
			if res.clr == nil {
				t.Fatal("clearance expected on degraded ALLOW")
			}
			rc := e.sensorRC()
			if rc == nil || rc.Phase != signal.PhaseSensor || len(rc.Prior) != 0 || rc.Sensor == nil || rc.Attrs["sensor_status"] != "ok" {
				t.Fatalf("rc %+v", rc)
			}
			ev := e.sink.last(t)
			if ev.EventType != "challenge_pass" || ev.Outcome != "destination" || !contains(ev.Degraded, "sensor-snapshot") || ev.Phase != "sensor" {
				t.Fatalf("event %+v", ev)
			}
			eventually(t, func() bool { c := e.obs.all(); return len(c) == 1 && c[0].verdict == tc.wantVerdict })
		})
	}
}

// Fix 1 (counterpart): a missing/consumed snapshot stays invalid (replay protection).
func TestCollectSnapshotMissingStaysInvalid(t *testing.T) {
	e := newSensorEnv(t, nil)
	e.putLink(baseLink("sl"))
	e.eng.fn = decide(engine.ActionAllow)
	p := e.loadPage(t, "/sl")
	e.mr.Del(contract.SensorSnapshotKey(e.tid(t, p.ticket)))
	if r := e.collect(t, p, samplePayload(t)); r.U != "https://decoy.example/" {
		t.Fatalf("missing snapshot must decoy, got %q", r.U)
	}
	if e.sensorRC().Attrs["sensor_status"] != "invalid" {
		t.Fatal("status")
	}
}

// Fix 3: sensor-phase Features keep the phase-1 values the Prior replay cannot carry.
func TestCollectFeaturesCarryPhase1Values(t *testing.T) {
	e := newSensorEnv(t, nil)
	e.putLink(baseLink("sl"))
	e.eng.fn = func(rc *signal.RequestContext, p engine.Policy) engine.Decision {
		if rc.Phase == signal.PhaseSensor {
			return engine.Decision{RequestID: rc.RequestID, Action: engine.ActionAllow, Risk: 10, Phase: signal.PhaseSensor,
				Features: map[string]float64{"l1.zero.weight": 0, "l3.auto.cdp": 0.5, "l1.disabled.sig": 0}}
		}
		return engine.Decision{RequestID: rc.RequestID, Action: engine.ActionAllow, Risk: 10,
			Features: map[string]float64{"l1.zero.weight": 0.7, "l1.disabled.sig": 0.9, "l1.silent": 0}}
	}
	p := e.loadPage(t, "/sl")
	e.collect(t, p, samplePayload(t))
	f := e.sink.last(t).Features
	if f["l1.zero.weight"] != 0.7 || f["l1.disabled.sig"] != 0.9 || f["l3.auto.cdp"] != 0.5 {
		t.Fatalf("features %v", f)
	}
}

type riskObserver struct {
	fakeObserver
	mu2   sync.Mutex
	risks []float64
}

func (r *riskObserver) ObserveRisk(_ context.Context, dh, iph, verdict string, risk float64) error {
	r.mu2.Lock()
	r.risks = append(r.risks, risk)
	r.mu2.Unlock()
	return r.fakeObserver.Observe(context.Background(), dh, iph, verdict)
}

// Fix 11: an observer implementing RiskObserver receives the decision risk.
func TestCollectRiskObserverGetsRisk(t *testing.T) {
	ro := &riskObserver{}
	e := newSensorEnv(t, func(_ *config.Config, o *Options) { o.Observer = ro })
	e.putLink(baseLink("sl"))
	e.eng.fn = func(rc *signal.RequestContext, p engine.Policy) engine.Decision {
		if rc.Phase == signal.PhaseSensor {
			return engine.Decision{RequestID: rc.RequestID, Action: engine.ActionDeceive, Risk: 95, Phase: signal.PhaseSensor}
		}
		return engine.Decision{RequestID: rc.RequestID, Action: engine.ActionAllow, Risk: 10}
	}
	p := e.loadPage(t, "/sl")
	e.collect(t, p, samplePayload(t))
	eventually(t, func() bool {
		ro.mu2.Lock()
		defer ro.mu2.Unlock()
		c := ro.all()
		return len(ro.risks) == 1 && ro.risks[0] == 95 && len(c) == 1 && c[0].verdict == "bot"
	})
}
