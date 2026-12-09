package server

import (
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"testing"

	"github.com/quic-go/quic-go/http3"

	"antibot/decision/engine"
	"antibot/internal/contract"
)

// The request-phase answer of a notfound link equals the answer for an unknown slug: status, headers, body.
func TestBotNotFoundRequestPhaseIdentical(t *testing.T) {
	e := newSensorEnv(t, nil)
	l := baseLink("nf")
	l.Protection.BotAction = "notfound"
	e.putLink(l)
	e.eng.fn = decide(engine.ActionBlock)

	unknown := e.get("/does-not-exist")
	r := e.get("/nf")
	if r.Code != 404 || r.Code != unknown.Code {
		t.Fatalf("status %d vs %d", r.Code, unknown.Code)
	}
	if !reflect.DeepEqual(r.Header(), unknown.Header()) {
		t.Fatalf("headers differ:\n%v\n%v", r.Header(), unknown.Header())
	}
	if body(r) != body(unknown) {
		t.Fatal("bodies differ")
	}
	for _, h := range []string{"Set-Cookie", "X-Ab-Debug"} {
		if r.Header().Get(h) != "" {
			t.Fatalf("%s present", h)
		}
	}
	if cc := r.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("cache-control %q", cc)
	}
	ev := e.sink.last(t)
	if ev.Action != "BLOCK" || ev.Outcome != contract.OutcomeBot404 || ev.BotAction != "notfound" {
		t.Fatalf("%+v", ev)
	}
}

// A bot verdict in a later phase answers the link's own URL and sets the marker; the next request phase answers 404 without a decision.
func TestBotNotFoundLaterPhaseMarker(t *testing.T) {
	e := newSensorEnv(t, nil)
	l := baseLink("nf")
	l.Protection.BotAction = "notfound"
	e.putLink(l)
	e.phased(engine.ActionAllow, engine.ActionBlock)
	p := e.loadPage(t, "/nf?utm=1")
	res := e.collect(t, p, samplePayload(t))
	if res.U != "https://localhost/nf?utm=1" || res.clr != nil {
		t.Fatalf("u=%q clearance=%v", res.U, res.clr != nil)
	}
	ev := e.sink.last(t)
	if ev.EventType != "challenge_fail" || ev.Action != "BLOCK" || ev.Outcome != contract.OutcomeBot404 {
		t.Fatalf("%+v", ev)
	}
	key := contract.NotFoundMarkerKey(l.ID, ev.IPHash)
	if v, _ := e.mr.Get(key); v != "1" || e.mr.TTL(key) != contract.NotFoundMarkerTTL {
		t.Fatalf("marker %q ttl %v", v, e.mr.TTL(key))
	}

	before := e.eng.count()
	r := e.get("/nf?utm=1")
	if e.eng.count() != before {
		t.Fatalf("decision ran with a marker (%d -> %d)", before, e.eng.count())
	}
	if ev := e.sink.last(t); ev.Outcome != contract.OutcomeBot404 || ev.Phase != "request" || ev.Action != "BLOCK" {
		t.Fatalf("%+v", ev)
	}
	unknown := e.get("/does-not-exist")
	if r.Code != 404 || body(r) != body(unknown) || !reflect.DeepEqual(r.Header(), unknown.Header()) {
		t.Fatalf("marker request: %d", r.Code)
	}
}

// The marker is only honoured for notfound links; other links (even with a marker) run the decision as usual.
func TestBotNotFoundMarkerOnlyForNotFoundLinks(t *testing.T) {
	e := newSensorEnv(t, nil)
	l := baseLink("dc")
	e.putLink(l)
	e.eng.fn = decide(engine.ActionAllow)
	probe := e.get("/dc")
	iph := e.sink.last(t).IPHash
	if probe.Code == 404 || iph == "" {
		t.Fatalf("%d %q", probe.Code, iph)
	}
	e.mr.Set(contract.NotFoundMarkerKey(l.ID, iph), "1")
	before := e.eng.count()
	if r := e.get("/dc"); r.Code == 404 || e.eng.count() != before+1 {
		t.Fatalf("decoy link with marker: %d, decisions %d", r.Code, e.eng.count()-before)
	}
	// a Redis error is no marker
	if e.h.hasNFMarker(t.Context(), "link-nf2", iph) {
		t.Fatal("marker without key")
	}
	e.mr.Close()
	if e.h.hasNFMarker(t.Context(), l.ID, iph) {
		t.Fatal("redis error must mean no marker")
	}
}

func TestPolicyForAcceptsNotFound(t *testing.T) {
	l := baseLink("x")
	l.Protection.BotAction = "notfound"
	if p := policyFor(l); p.BotAction != engine.BotActionNotFound {
		t.Fatalf("%q", p.BotAction)
	}
}

// ---- HSTS (architecture 18.5) ----

func TestWithHSTS(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) })
	rec := httptest.NewRecorder()
	withHSTS(next, "max-age=31536000").ServeHTTP(rec, httptest.NewRequest("GET", "/x", nil))
	if rec.Header().Get("Strict-Transport-Security") != "max-age=31536000" {
		t.Fatalf("%v", rec.Header())
	}
	rec = httptest.NewRecorder()
	withHSTS(next, "").ServeHTTP(rec, httptest.NewRequest("GET", "/x", nil))
	if _, ok := rec.Header()["Strict-Transport-Security"]; ok {
		t.Fatal("empty value must not send the header")
	}
}

// HSTS on TLS and HTTP/3 responses (redirect, 404 and the edge's own routes), never on plain HTTP.
func TestHSTSTLSH3AndPlainHTTP(t *testing.T) {
	e := newEnv(t, nil)
	e.putLink(baseLink("hs"))
	e.eng.fn = decide(engine.ActionAllow)
	const want = "max-age=31536000"

	plain := httptest.NewServer(e.h)
	defer plain.Close()
	tlsSrv := httptest.NewUnstartedServer(withHSTS(e.h, want))
	tlsSrv.EnableHTTP2 = true
	tlsSrv.StartTLS()
	defer tlsSrv.Close()

	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	for _, path := range []string{"/hs", "/nope", "/healthz"} {
		pr, err := (&http.Client{CheckRedirect: noRedirect}).Get(plain.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		pr.Body.Close()
		if v := pr.Header.Get("Strict-Transport-Security"); v != "" {
			t.Fatalf("plain HTTP %s sent HSTS %q", path, v)
		}
		c := tlsSrv.Client()
		c.CheckRedirect = noRedirect
		tr, err := c.Get(tlsSrv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		tr.Body.Close()
		if v := tr.Header.Get("Strict-Transport-Security"); v != want {
			t.Fatalf("TLS %s HSTS %q", path, v)
		}
	}

	tlsConf := &tls.Config{Certificates: []tls.Certificate{testCert(t)}, MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	errc := make(chan error, 1)
	h3s, err := StartHTTP3("127.0.0.1:0", tlsConf, withHSTS(e.h, want), log, errc, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h3s.Shutdown(t.Context()) })
	h3c := &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	t.Cleanup(func() { _ = h3c.Close() })
	port := strconv.Itoa(h3s.Addr().(*net.UDPAddr).Port)
	for _, path := range []string{"/hs", "/nope"} {
		req, _ := http.NewRequest(http.MethodGet, "https://localhost:"+port+path, nil)
		resp, err := h3c.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.ProtoMajor != 3 || resp.Header.Get("Strict-Transport-Security") != want {
			t.Fatalf("h3 %s: proto %s HSTS %q", path, resp.Proto, resp.Header.Get("Strict-Transport-Security"))
		}
	}
}

// A failed PoW on a notfound link answers the link's own URL and sets the marker (later phase: PoW verify).
func TestBotNotFoundPowVerify(t *testing.T) {
	e := newChalEnv(t, nil)
	l := e.powLink("pn", "pow")
	l.Protection.BotAction = "notfound"
	e.putLink(l)
	e.script(engine.ActionChallenge, engine.ActionChallenge, chalAllow)
	pg, pp := e.toPow(t, "pn?q=1", samplePayload(t))
	good := solve(t, e.cfg.TokenKey, pp.boot.T, e.now)
	seed, _ := contract.DecodePowSeed(mustTicket(t, e, pp.boot.T).Seed)
	bad := good + 1
	for contract.PowCheck(seed, bad, pp.boot.Bits) {
		bad++
	}
	res := e.verify(contract.PowVerifyPath, verifyBodyJSON(pp.boot.T, bad, nil), pg.dev)
	if res.U != "https://localhost/pn?q=1" || res.clr != nil {
		t.Fatalf("u=%q", res.U)
	}
	ev := e.sink.last(t)
	if ev.EventType != contract.EventTypeChallengeFail || ev.Action != "BLOCK" || ev.Outcome != contract.OutcomeBot404 {
		t.Fatalf("%+v", ev)
	}
	if !e.mr.Exists(contract.NotFoundMarkerKey(l.ID, ev.IPHash)) {
		t.Fatal("marker not set")
	}
	if r := e.get("/pn?q=1"); r.Code != 404 {
		t.Fatalf("marked request: %d", r.Code)
	}
}
