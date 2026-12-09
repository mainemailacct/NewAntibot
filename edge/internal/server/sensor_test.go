package server

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"antibot/decision/engine"
	"antibot/decision/signal"
	"antibot/internal/contract"
)

func sensorLink(slug string, mut func(*contract.LinkConfig)) *contract.LinkConfig {
	l := baseLink(slug)
	if mut != nil {
		mut(l)
	}
	return l
}

// ---- request phase (architecture 15.1 step 1) ----

func TestSensorPageServed(t *testing.T) {
	e := newSensorEnv(t, func(c *configT, o *Options) { o.STUNURL = "stun:edge.example:3478" })
	e.putLink(baseLink("sl"))
	e.phased(engine.ActionAllow, engine.ActionAllow)
	base := e.eng.fn
	e.eng.fn = func(rc *signal.RequestContext, pol engine.Policy) engine.Decision { // risk >= balanced Challenge (45): STUN is adaptive
		d := base(rc, pol)
		if rc.Phase != signal.PhaseSensor {
			d.Risk = 50
		}
		return d
	}
	p := e.loadPage(t, "/sl?utm=1", func(r *http.Request) {
		r.Header.Set("Accept-Language", "de-CH,de;q=0.9")
		r.Header.Set("Sec-CH-UA", `"Chromium";v="131"`)
		r.Header.Set("User-Agent", "Mozilla/5.0 test")
	})
	hd := p.rec.Header()
	if want := contract.SensorCSP(p.nonce); p.nonce == "" || hd.Get("Content-Security-Policy") != want {
		t.Fatalf("csp %q want %q", hd.Get("Content-Security-Policy"), want)
	}
	if hd.Get("Cache-Control") != "no-store" || hd.Get("Referrer-Policy") != "no-referrer" || !strings.Contains(hd.Get("X-Robots-Tag"), "noindex") {
		t.Fatalf("headers %v", hd)
	}
	for _, want := range []string{
		`<meta name="robots" content="noindex">`,
		`src="/__ab/s/b1a2c3.js"`, `integrity="sha384-`, `crossorigin="anonymous" defer></script>`,
		`<noscript><a href="/__ab/s/nojs?t=` + p.ticket + `">Continue</a></noscript>`,
		`<head><meta charset="utf-8"><meta name="robots" content="noindex"><title>Redirecting</title><noscript><meta http-equiv="refresh" content="0;url=/__ab/s/nojs?t=` + p.ticket + `"></noscript></head>`,
	} {
		if !strings.Contains(p.body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if p.stun == nil || *p.stun != "stun:edge.example:3478" {
		t.Fatalf("stun %v", p.stun)
	}
	tid := e.tid(t, p.ticket)
	if p.key != base64StdKey(e, tid) {
		t.Fatal("boot key is not DeriveSensorKey(tid)")
	}
	if p.dev == nil {
		t.Fatal("device cookie missing on the sensor page")
	}
	// snapshot
	raw, err := e.mr.Get(contract.SensorSnapshotKey(tid))
	if err != nil || !strings.Contains(raw, `"rawQuery":"utm=1"`) || !strings.Contains(raw, `"l1.asn.datacenter"`) ||
		!strings.Contains(raw, `"acceptLanguage":"de-CH,de;q=0.9"`) || !strings.Contains(raw, `sec-ch-ua`) || !strings.Contains(raw, `"country":"CH"`) {
		t.Fatalf("snapshot %q %v", raw, err)
	}
	if ttl := e.mr.TTL(contract.SensorSnapshotKey(tid)); ttl != contract.SnapshotTTL {
		t.Fatalf("snapshot ttl %v", ttl)
	}
	ev := e.sink.last(t)
	if ev.EventType != "decision" || ev.Outcome != "sensor" || ev.Phase != "request" || ev.Action != "ALLOW" || len(ev.Degraded) != 0 {
		t.Fatalf("event %+v", ev)
	}
	if rc := e.eng.last(); rc.Phase != signal.PhaseRequest {
		t.Fatalf("phase %q", rc.Phase)
	}
	// no sensor-phase engine call happened and no destination leaked
	if strings.Contains(p.body, "shop.example.com") {
		t.Fatal("destination leaked into the sensor page")
	}
}

func base64StdKey(e *sensorEnv, tid string) string {
	return stdB64(contract.DeriveSensorKey(e.cfg.TokenKey, tid))
}

// WebRTC/STUN is adaptive: a low-risk visitor (phase-1 risk below the link's Challenge threshold) never gets a STUN url.
func TestSensorPageNoStunForLowRisk(t *testing.T) {
	e := newSensorEnv(t, func(c *configT, o *Options) { o.STUNURL = "stun:edge.example:3478" })
	e.putLink(baseLink("sl"))
	e.phased(engine.ActionAllow, engine.ActionAllow) // phase-1 risk 40 < 45
	p := e.loadPage(t, "/sl")
	if p.stun != nil || !strings.Contains(p.body, `"s":null`) {
		t.Fatalf("low-risk visitor must not get a STUN url: %s", p.body)
	}
}

func TestSensorPageNullStun(t *testing.T) {
	e := newSensorEnv(t, nil)
	e.putLink(baseLink("sl"))
	p := e.loadPage(t, "/sl")
	if p.stun != nil || !strings.Contains(p.body, `"s":null`) {
		t.Fatalf("stun should be null: %s", p.body)
	}
}

func TestSensorHEAD(t *testing.T) {
	e := newSensorEnv(t, nil)
	e.putLink(baseLink("sl"))
	rec := e.get("/sl", func(r *http.Request) { r.Method = http.MethodHead })
	if rec.Code != 200 || body(rec) != "" || rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("%d %q", rec.Code, body(rec))
	}
}

func TestSensorExitsBeforePage(t *testing.T) {
	cases := []struct {
		name string
		dec  engine.Decision
	}{
		{"whitelist", engine.Decision{Action: engine.ActionWhitelist, VetoedBy: "whitelist"}},
		{"verified agent veto", engine.Decision{Action: engine.ActionAllow, VetoedBy: "l1.agent.verified", Category: signal.CatVerifiedAgent}},
		{"bot action decoy", engine.Decision{Action: engine.ActionDeceive, Risk: 95}},
		{"bot action block", engine.Decision{Action: engine.ActionBlock, Risk: 95}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newSensorEnv(t, nil)
			l := baseLink("sl")
			l.Protection.BotAction = "decoy"
			e.putLink(l)
			e.eng.fn = func(*signal.RequestContext, engine.Policy) engine.Decision { return c.dec }
			rec := e.get("/sl")
			if rec.Code != 302 {
				t.Fatalf("status %d", rec.Code)
			}
			if strings.Contains(body(rec), "ab-boot") {
				t.Fatal("sensor page served")
			}
			if ev := e.sink.last(t); ev.Outcome == "sensor" {
				t.Fatalf("event %+v", ev)
			}
		})
	}
	// verified agents get the real destination
	e := newSensorEnv(t, nil)
	e.putLink(baseLink("sl"))
	e.eng.fn = func(*signal.RequestContext, engine.Policy) engine.Decision { return cases[1].dec }
	if loc := e.get("/sl?utm=1").Header().Get("Location"); !strings.HasPrefix(loc, "https://shop.example.com/") {
		t.Fatalf("loc %q", loc)
	}
}

func TestSensorClearanceFastPath(t *testing.T) {
	e := newSensorEnv(t, nil)
	e.putLink(baseLink("sl"))
	e.phased(engine.ActionAllow, engine.ActionAllow)
	p := e.loadPage(t, "/sl?utm=1")
	e.fetchJS(p, "")
	res := e.collect(t, p, samplePayload(t))
	if res.clr == nil {
		t.Fatal("no clearance")
	}
	// next navigation with clearance + device cookie: straight redirect, no page
	before := len(e.sink.all())
	rec := e.get("/sl?utm=2", func(r *http.Request) { r.AddCookie(res.clr); r.AddCookie(p.dev) })
	if rec.Code != 302 || e.eng.last().Attrs["clearance"] != "valid" {
		t.Fatalf("status %d attrs %v", rec.Code, e.eng.last().Attrs)
	}
	if ev := e.sink.all()[before]; ev.Outcome == "sensor" || ev.Phase != "request" {
		t.Fatalf("event %+v", ev)
	}
	// even when phase 1 still says CHALLENGE there is no interstitial
	e.phased(engine.ActionChallenge, engine.ActionAllow)
	rec = e.get("/sl", func(r *http.Request) { r.AddCookie(res.clr); r.AddCookie(p.dev) })
	if rec.Code != 302 || strings.Contains(body(rec), "<script") {
		t.Fatalf("status %d", rec.Code)
	}
	// a clearance without the device cookie is invalid -> sensor page again
	e.phased(engine.ActionAllow, engine.ActionAllow)
	if rec := e.get("/sl", func(r *http.Request) { r.AddCookie(res.clr) }); rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
}

func TestSensorModes(t *testing.T) {
	cases := []struct {
		name      string
		mut       func(*contract.LinkConfig)
		req       engine.Action
		wantPage  bool
		wantTokPg bool
	}{
		{"balanced allow", nil, engine.ActionAllow, true, false},
		{"strict challenge", func(l *contract.LinkConfig) { l.Protection.Mode = "strict" }, engine.ActionChallenge, true, false},
		{"permissive allow adaptive", func(l *contract.LinkConfig) { l.Protection.Mode = "permissive" }, engine.ActionAllow, false, false},
		{"permissive challenge adaptive", func(l *contract.LinkConfig) { l.Protection.Mode = "permissive" }, engine.ActionChallenge, true, false},
		{"explicit adaptive allow", func(l *contract.LinkConfig) { l.Protection.Sensor = "adaptive" }, engine.ActionAllow, false, false},
		{"explicit always on permissive", func(l *contract.LinkConfig) { l.Protection.Mode = "permissive"; l.Protection.Sensor = "always" }, engine.ActionAllow, true, false},
		{"off allow", func(l *contract.LinkConfig) { l.Protection.Sensor = "off" }, engine.ActionAllow, false, false},
		{"off challenge -> M1 token page", func(l *contract.LinkConfig) { l.Protection.Sensor = "off" }, engine.ActionChallenge, false, true},
		{"challengeType none forces off", func(l *contract.LinkConfig) { l.Protection.ChallengeType = "none" }, engine.ActionAllow, false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newSensorEnv(t, nil)
			e.putLink(sensorLink("sl", c.mut))
			e.eng.fn = decide(c.req)
			rec := e.get("/sl?utm=1")
			b := body(rec)
			isSensor := strings.Contains(b, `id="ab-boot"`)
			isTok := rec.Code == 200 && !isSensor
			if isSensor != c.wantPage || isTok != c.wantTokPg {
				t.Fatalf("status %d sensor=%v token=%v", rec.Code, isSensor, isTok)
			}
			if !c.wantPage && !c.wantTokPg && rec.Code != 302 {
				t.Fatalf("status %d", rec.Code)
			}
		})
	}
}

func TestSensorDegradedFallsBackToM1(t *testing.T) {
	t.Run("bundle missing", func(t *testing.T) {
		e := newSensorEnv(t, func(c *configT, o *Options) { c.SensorDir = t.TempDir() })
		e.putLink(baseLink("sl"))
		e.eng.fn = decide(engine.ActionChallenge)
		rec := e.get("/sl?utm=1")
		if rec.Code != 200 || !strings.Contains(body(rec), "/__ab/c/verify") {
			t.Fatalf("expected the M1 token page, got %d", rec.Code)
		}
		if ev := e.sink.last(t); ev.Outcome != "challenge" || !contains(ev.Degraded, "sensor") {
			t.Fatalf("%+v", ev)
		}
		e.eng.fn = decide(engine.ActionAllow)
		if rec := e.get("/sl"); rec.Code != 302 {
			t.Fatalf("allow path status %d", rec.Code)
		}
		if ev := e.sink.last(t); ev.Outcome != "destination" || !contains(ev.Degraded, "sensor") {
			t.Fatalf("%+v", ev)
		}
	})
	t.Run("ticket store down", func(t *testing.T) {
		e := newSensorEnv(t, nil)
		e.putLink(baseLink("sl"))
		e.eng.fn = decide(engine.ActionAllow)
		e.rdb.AddHook(failSet{})
		rec := e.get("/sl")
		if rec.Code != 302 {
			t.Fatalf("status %d", rec.Code)
		}
		if ev := e.sink.last(t); !contains(ev.Degraded, "sensor") || ev.Outcome == "sensor" {
			t.Fatalf("%+v", ev)
		}
	})
	t.Run("no degraded mark when sensor is off", func(t *testing.T) {
		e := newSensorEnv(t, func(c *configT, o *Options) { c.SensorDir = t.TempDir() })
		e.putLink(sensorLink("sl", func(l *contract.LinkConfig) { l.Protection.Sensor = "off" }))
		e.get("/sl")
		if ev := e.sink.last(t); len(ev.Degraded) != 0 {
			t.Fatalf("%+v", ev)
		}
	})
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func TestPolicyOverrides(t *testing.T) {
	e := newSensorEnv(t, nil)
	e.putLink(sensorLink("sl", func(l *contract.LinkConfig) {
		l.Protection.Overrides = &contract.Overrides{Weights: map[string]float64{"l5.tz.geo_mismatch": 0.8}, Disabled: []string{"l4.webrtc.ip_mismatch"}}
	}))
	e.phased(engine.ActionAllow, engine.ActionAllow)
	p := e.loadPage(t, "/sl")
	e.collect(t, p, samplePayload(t))
	for i, pol := range e.eng.policy {
		if pol.WeightOverrides["l5.tz.geo_mismatch"] != 0.8 || len(pol.DisabledSignals) != 1 || pol.DisabledSignals[0] != "l4.webrtc.ip_mismatch" {
			t.Fatalf("call %d policy %+v", i, pol)
		}
	}
	if len(e.eng.policy) != 2 {
		t.Fatalf("engine calls %d", len(e.eng.policy))
	}
}

// ---- sensor routes ----

func TestSensorJSRoute(t *testing.T) {
	e := newSensorEnv(t, nil)
	e.putLink(baseLink("sl"))
	p := e.loadPage(t, "/sl")
	rec := e.fetchJS(p, "")
	etag := rec.Header().Get("ETag")
	if rec.Code != 200 || body(rec) != "/* fake sensor */" || !strings.HasPrefix(etag, `"`) || strings.HasPrefix(etag, "W/") ||
		rec.Header().Get("Cache-Control") != "no-cache" || !strings.Contains(rec.Header().Get("Content-Type"), "javascript") {
		t.Fatalf("%d %v", rec.Code, rec.Header())
	}
	did := p.dev.Value
	if _, err := e.mr.Get(contract.SensorJSKey(did)); err != nil {
		t.Fatal("marker missing after 200")
	}
	if ttl := e.mr.TTL(contract.SensorJSKey(did)); ttl != contract.SensorJSTTL {
		t.Fatalf("ttl %v", ttl)
	}
	e.mr.Del(contract.SensorJSKey(did))
	rec = e.fetchJS(p, etag)
	if rec.Code != 304 || body(rec) != "" || rec.Header().Get("ETag") != etag {
		t.Fatalf("304 expected, got %d", rec.Code)
	}
	if _, err := e.mr.Get(contract.SensorJSKey(did)); err != nil {
		t.Fatal("marker missing after 304")
	}
	if rec := e.fetchJS(p, `"other"`); rec.Code != 200 {
		t.Fatalf("mismatching etag must 200, got %d", rec.Code)
	}
	if rec := e.get("/__ab/s/zzzz.js"); rec.Code != 404 {
		t.Fatalf("unknown build %d", rec.Code)
	}
	if rec := e.get("/__ab/s/other"); rec.Code != 404 {
		t.Fatalf("unknown route %d", rec.Code)
	}
	// without the device cookie nothing is recorded
	e.mr.FlushAll()
	e.get("/__ab/s/b1a2c3.js")
	if len(e.mr.Keys()) != 0 {
		t.Fatalf("keys %v", e.mr.Keys())
	}
	// unknown build never records
	e.get("/__ab/s/zzzz.js", func(r *http.Request) { r.AddCookie(p.dev) })
	if len(e.mr.Keys()) != 0 {
		t.Fatalf("keys %v", e.mr.Keys())
	}
}

func TestSensorBundleReload(t *testing.T) {
	e := newSensorEnv(t, nil)
	e.putLink(baseLink("sl"))
	e.h.bundle.recheck = time.Millisecond
	e.h.bundle.nextCheck.Store(0)
	writeBundle(t, e.dir, "nb2", "/* v2 */")
	time.Sleep(5 * time.Millisecond)
	if rec := e.get("/__ab/s/nb2.js"); rec.Code != 200 || body(rec) != "/* v2 */" {
		t.Fatalf("reload failed: %d", rec.Code)
	}
	if rec := e.get("/__ab/s/b1a2c3.js"); rec.Code != 404 {
		t.Fatalf("old build %d", rec.Code)
	}
}

func TestPing(t *testing.T) {
	e := newSensorEnv(t, nil)
	rec := e.get("/__ab/s/ping")
	if rec.Code != 204 || body(rec) != "" {
		t.Fatalf("%d", rec.Code)
	}
	if rec := e.post("/__ab/s/ping", ""); rec.Code != 405 {
		t.Fatalf("%d", rec.Code)
	}
}
