package server

import (
	"net/http"
	"strings"
	"testing"

	"antibot/decision/engine"
	"antibot/decision/signal"
	"antibot/edge/internal/config"
)

func devEnv(t *testing.T, mut func(*config.Config)) *env {
	return newEnv(t, func(c *config.Config, o *Options) {
		c.DevTrustTestHeaders = true
		c.DevDebug = true
		if mut != nil {
			mut(c)
		}
	})
}

func TestAsIPCookie(t *testing.T) {
	e := devEnv(t, nil)
	e.putLink(baseLink("d"))
	rec := e.get("/__ab/dev/as-ip?ip=203.0.113.9&next=/d%3Futm%3D1")
	c := cookieOf(rec, "__ab_test_ip")
	if rec.Code != 302 || rec.Header().Get("Location") != "/d?utm=1" || c == nil || c.Value != "203.0.113.9" || !c.HttpOnly || c.MaxAge != 0 || !c.Expires.IsZero() {
		t.Fatalf("%d %q %+v", rec.Code, rec.Header().Get("Location"), c)
	}
	// the cookie is treated like X-AB-Test-Client-IP
	e.getDecided("/d", func(r *http.Request) { r.AddCookie(c) })
	if got := e.eng.last().ClientIP.String(); got != "203.0.113.9" {
		t.Fatalf("client ip %s", got)
	}
	if _, leaked := e.eng.last().Cookies["__ab_test_ip"]; leaked {
		t.Fatal("test cookie visible to collectors")
	}
	// the header wins when both are present
	e.getDecided("/d", func(r *http.Request) { r.AddCookie(c); r.Header.Set("X-AB-Test-Client-IP", "198.51.100.77") })
	if got := e.eng.last().ClientIP.String(); got != "198.51.100.77" {
		t.Fatalf("client ip %s", got)
	}
	// invalid cookie value falls back to the socket peer
	e.getDecided("/d", func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "__ab_test_ip", Value: "nonsense"}) })
	if got := e.eng.last().ClientIP.String(); got != "198.51.100.7" {
		t.Fatalf("client ip %s", got)
	}
	// clear
	rec = e.get("/__ab/dev/as-ip?clear=1&next=/d")
	if cc := cookieOf(rec, "__ab_test_ip"); cc == nil || cc.MaxAge >= 0 || rec.Header().Get("Location") != "/d" {
		t.Fatalf("clear: %+v %q", cc, rec.Header().Get("Location"))
	}
	// invalid ip
	if rec := e.get("/__ab/dev/as-ip?ip=bogus"); rec.Code != 400 || cookieOf(rec, "__ab_test_ip") != nil {
		t.Fatalf("%d", rec.Code)
	}
}

func TestAsIPNextIsSameOriginOnly(t *testing.T) {
	e := devEnv(t, nil)
	for next, want := range map[string]string{
		"":                      "/",
		"/ok":                   "/ok",
		"/a/b?c=d":              "/a/b?c=d",
		"//evil.example/x":      "/",
		"https://evil.example/": "/",
		"http:evil.example":     "/",
		"/\\evil.example":       "/",
		"\\evil.example":        "/",
		"relative":              "/",
		"/x\r\nSet-Cookie: a=b": "/",
		"javascript:alert(1)":   "/",
	} {
		rec := e.get("/__ab/dev/as-ip?ip=203.0.113.9&next=" + urlQ(next))
		if got := rec.Header().Get("Location"); got != want {
			t.Errorf("next %q -> %q want %q", next, got, want)
		}
	}
}

func urlQ(s string) string {
	return strings.NewReplacer("%", "%25", "&", "%26", "#", "%23", "\r", "%0D", "\n", "%0A", " ", "%20", "?", "%3F", "=", "%3D").Replace(s)
}

func TestAsIPRefusedOutsideDev(t *testing.T) {
	for name, mut := range map[string]func(*config.Config){
		"prod":              func(c *config.Config) { c.Env = "prod" },
		"trust headers off": func(c *config.Config) { c.DevTrustTestHeaders = false },
	} {
		t.Run(name, func(t *testing.T) {
			e := devEnv(t, mut)
			e.putLink(baseLink("d"))
			rec := e.get("/__ab/dev/as-ip?ip=203.0.113.9&next=/d")
			if rec.Code != 404 || cookieOf(rec, "__ab_test_ip") != nil {
				t.Fatalf("%d", rec.Code)
			}
			// and the cookie is ignored even if a client sends it
			e.get("/d", func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "__ab_test_ip", Value: "203.0.113.9"}) })
			if e.eng.last().ClientIP.String() != "198.51.100.7" {
				t.Fatalf("cookie honoured: %s", e.eng.last().ClientIP)
			}
		})
	}
}

func TestAsIPDrivesSensorPhaseToo(t *testing.T) {
	e := newSensorEnv(t, func(c *config.Config, o *Options) { c.DevTrustTestHeaders = true })
	e.putLink(baseLink("sl"))
	e.phased(engine.ActionAllow, engine.ActionAllow)
	ck := &http.Cookie{Name: "__ab_test_ip", Value: "203.0.113.9"}
	p := e.loadPage(t, "/sl?utm=1", func(r *http.Request) { r.AddCookie(ck) })
	e.collect(t, p, samplePayload(t), func(r *http.Request) { r.AddCookie(ck) })
	rc := e.sensorRC()
	if rc.ClientIP.String() != "203.0.113.9" || rc.Attrs["ip_changed"] != "0" {
		t.Fatalf("%s %v", rc.ClientIP, rc.Attrs)
	}
	_ = signal.PhaseSensor
}
