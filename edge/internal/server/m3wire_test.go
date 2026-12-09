package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	natstest "github.com/nats-io/nats-server/v2/test"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"antibot/decision/engine"
	"antibot/decision/model/registry"
	"antibot/decision/pat"
	"antibot/decision/pat/testissuer"
	"antibot/decision/signal"
	"antibot/edge/internal/config"
	"antibot/edge/internal/events"
	"antibot/internal/contract"
)

// ---- Private Access Tokens ----

var (
	patImgRe  = regexp.MustCompile(`<img src="(/__ab/s/pat\?t=[^"]+)"`)
	patChalRe = regexp.MustCompile(`challenge="([^"]+)"`)
)

func authFor(t *testing.T, iss *testissuer.Issuer, wwwAuth string) string {
	t.Helper()
	m := patChalRe.FindStringSubmatch(wwwAuth)
	if m == nil {
		t.Fatalf("no challenge in %q", wwwAuth)
	}
	raw, err := base64.RawURLEncoding.DecodeString(m[1])
	if err != nil {
		t.Fatal(err)
	}
	ch, err := pat.ParseTokenChallenge(raw)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := iss.Issue(ch)
	if err != nil {
		t.Fatal(err)
	}
	return `PrivateToken token="` + base64.RawURLEncoding.EncodeToString(tok) + `"`
}

func TestPATRoute(t *testing.T) {
	iss, err := testissuer.New("issuer.example")
	if err != nil {
		t.Fatal(err)
	}
	e := newTrapEnv(t, func(c *config.Config, o *Options) { c.PATIssuers = []pat.Issuer{iss.Info} })
	e.putLink(baseLink("p"))
	pg := e.loadPage(t, "/p")
	m := patImgRe.FindStringSubmatch(pg.body)
	if m == nil {
		t.Fatalf("sensor page has no PAT image: %s", pg.body)
	}
	if csp := pg.rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "img-src 'self'") {
		t.Fatalf("sensor CSP must allow the same-origin image: %s", csp)
	}
	patURL := m[1]

	// No Authorization: 401 + one PrivateToken challenge per issuer.
	rec := e.get(patURL)
	wa := rec.Header().Values("WWW-Authenticate")
	if rec.Code != 401 || len(wa) != 1 || !strings.HasPrefix(wa[0], "PrivateToken challenge=") || !strings.Contains(wa[0], "token-key=") {
		t.Fatalf("challenge: %d %v", rec.Code, wa)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("PAT answers must not be cached")
	}
	tid := e.tid(t, pg.ticket)
	if e.mr.Exists(contract.PATKey(tid)) {
		t.Fatal("marker before a token")
	}
	// A token for another ticket's challenge does not unlock this ticket.
	pgOther := e.loadPage(t, "/p")
	otherURL := patImgRe.FindStringSubmatch(pgOther.body)[1]
	otherAuth := authFor(t, iss, e.get(otherURL).Header().Get("WWW-Authenticate"))
	if rec := e.get(patURL, func(r *http.Request) { r.Header.Set("Authorization", otherAuth) }); rec.Code != 200 || e.mr.Exists(contract.PATKey(tid)) {
		t.Fatalf("cross-ticket token accepted: %d", rec.Code)
	}
	// Garbage token: plain 200 (no loop), no marker.
	if rec := e.get(patURL, func(r *http.Request) { r.Header.Set("Authorization", `PrivateToken token="AAAA"`) }); rec.Code != 200 || e.mr.Exists(contract.PATKey(tid)) {
		t.Fatalf("garbage token: %d", rec.Code)
	}
	// Valid token for this ticket: marker with TTL 90 s, then the collect carries attr pat=valid.
	auth := authFor(t, iss, wa[0])
	rec = e.get(patURL, func(r *http.Request) { r.Header.Set("Authorization", auth) })
	if rec.Code != 200 || !e.mr.Exists(contract.PATKey(tid)) || e.mr.TTL(contract.PATKey(tid)) != contract.PATTTL {
		t.Fatalf("valid token: %d", rec.Code)
	}
	e.collect(t, pg, samplePayload(t))
	if rc := e.sensorRC(); rc == nil || rc.Attrs[signal.AttrPAT] != signal.PATValid {
		t.Fatalf("attr pat: %+v", rc)
	}
	// The other page (no token) has no pat attr.
	e.collect(t, pgOther, samplePayload(t))
	if rc := e.sensorRC(); rc.Attrs[signal.AttrPAT] != "" {
		t.Fatalf("pat attr without a token: %q", rc.Attrs[signal.AttrPAT])
	}
	// Bad ticket: 404.
	if rec := e.get(contract.PATPath + "?t=garbage"); rec.Code != 404 {
		t.Fatalf("bad ticket %d", rec.Code)
	}
}

func TestPATOffByDefault(t *testing.T) {
	e := newTrapEnv(t, nil)
	e.putLink(baseLink("p"))
	pg := e.loadPage(t, "/p")
	if strings.Contains(pg.body, "<img") || strings.Contains(pg.rec.Header().Get("Content-Security-Policy"), "img-src") {
		t.Fatal("PAT markup without AB_PAT_ISSUERS")
	}
	if got := pg.rec.Header().Get("Content-Security-Policy"); got != contract.SensorCSP(pg.nonce) {
		t.Fatalf("sensor CSP changed without PAT: %s", got)
	}
	if rec := e.get(contract.PATPath + "?t=" + pg.ticket); rec.Code != 404 {
		t.Fatalf("route must be off: %d", rec.Code)
	}
}

// ---- model reload ----

func installModel(t *testing.T, dir, version string, raw []byte) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, version), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, version, "model.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func counterValue(t *testing.T, m *Metrics, name string) float64 {
	t.Helper()
	mfs, err := m.Reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() == name {
			var sum float64
			for _, mm := range mf.GetMetric() {
				sum += mm.GetCounter().GetValue()
			}
			return sum
		}
	}
	return 0
}

func TestModelSwapAndRefusal(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "decision", "model", "testdata", "model.json"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	var reg *registry.Registry
	e := newChalEnv(t, func(c *config.Config, o *Options) {
		c.DecoyGenerated = true
		m := NewMetrics()
		o.Metrics = m
		reg = registry.New(registry.Config{Dir: dir, Redis: nil, OnError: m.ModelLoadError, OnLoad: m.ModelLoaded})
		o.ModelMode = reg.ModeFor
	})
	e.putLink(baseLink("m"))
	eng, err := engine.New(engine.Config{Model: reg, CollectorTimeout: 2e9}, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.useReal(eng)
	apply := func(version, sha, mode string) error {
		b, _ := json.Marshal(contract.ModelRegistry{Version: version, SHA256: sha, Mode: mode})
		return reg.Apply(b)
	}
	hit := func() *contract.DecisionEvent {
		e.get("/m")
		return e.sink.last(t)
	}
	// No model: nothing reported.
	if ev := hit(); ev.ModelVersion != "" || ev.ModelApplied {
		t.Fatalf("model reported without a model: %+v", ev)
	}
	// Shadow: version and log-odds reported, not applied.
	sha1 := installModel(t, dir, "v1", raw)
	if err := apply("v1", sha1, "shadow"); err != nil {
		t.Fatal(err)
	}
	if ev := hit(); ev.ModelVersion != "v1" || ev.ModelApplied {
		t.Fatalf("shadow: %+v", ev)
	}
	// Active: applied.
	if err := apply("v1", sha1, "active"); err != nil {
		t.Fatal(err)
	}
	if ev := hit(); ev.ModelVersion != "v1" || !ev.ModelApplied {
		t.Fatalf("active: %+v", ev)
	}
	// Swap to v2 (same weights, different version/hash).
	raw2 := append(append([]byte(nil), raw...), ' ')
	sha2 := installModel(t, dir, "v2", raw2)
	if err := apply("v2", sha2, "active"); err != nil {
		t.Fatal(err)
	}
	if ev := hit(); ev.ModelVersion != "v2" || !ev.ModelApplied {
		t.Fatalf("swap: %+v", ev)
	}
	// A tampered model (hash mismatch) and a missing one are refused: v2 stays, the error counter counts.
	installModel(t, dir, "v3", []byte(`{"not":"the registered bytes"}`))
	if err := apply("v3", sha2, "active"); err == nil {
		t.Fatal("hash mismatch accepted")
	}
	if err := apply("v4", sha2, "active"); err == nil {
		t.Fatal("missing model accepted")
	}
	if ev := hit(); ev.ModelVersion != "v2" || !ev.ModelApplied {
		t.Fatalf("old model must stay: %+v", ev)
	}
	if n := counterValue(t, e.h.metrics, "ab_model_load_errors_total"); n != 2 {
		t.Fatalf("ab_model_load_errors_total = %v", n)
	}
	if n := counterValue(t, e.h.metrics, "ab_model_loads_total"); n != 2 {
		t.Fatalf("ab_model_loads_total = %v", n)
	}
}

func TestModelReloadOnChangedMessage(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "decision", "model", "testdata", "model.json"))
	if err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, nil)
	dir := t.TempDir()
	var mu sync.Mutex
	loaded := []string{}
	reg := registry.New(registry.Config{Dir: dir, Redis: e.rdb, Resync: -1, OnLoad: func(v string) {
		mu.Lock()
		loaded = append(loaded, v)
		mu.Unlock()
	}})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { reg.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	time.Sleep(100 * time.Millisecond) // subscription is up
	sha := installModel(t, dir, "20260101-0000-abc1234", raw)
	b, _ := json.Marshal(contract.ModelRegistry{Version: "20260101-0000-abc1234", SHA256: sha, Mode: "active"})
	e.mr.Set(contract.ModelActiveKey, string(b))
	e.mr.Publish(contract.ConfigEventsChannel, `{"type":"model.changed"}`)
	eventually(t, func() bool { return reg.Version() == "20260101-0000-abc1234" })
	if reg.ModeFor("any") != engine.ModelActive {
		t.Fatal("mode not applied")
	}
}

// ---- pixel -> NATS ----

func TestPixelPublishesToNATS(t *testing.T) {
	opts := natstest.DefaultTestOptions
	opts.Port = -1
	opts.JetStream = true
	opts.StoreDir = t.TempDir()
	s := natstest.RunServer(&opts)
	t.Cleanup(s.Shutdown)
	pub, err := events.NewPublisher(events.Options{URL: s.ClientURL()})
	if err != nil {
		t.Fatal(err)
	}
	nc, err := nats.Connect(s.ClientURL())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	js, _ := jetstream.New(nc)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := events.EnsureStream(ctx, js, time.Hour); err != nil {
		t.Fatal(err)
	}
	msgs := make(chan *nats.Msg, 4)
	sub, err := nc.ChanSubscribe(contract.ConversionSubject, msgs)
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Unsubscribe()
	nc.Flush()

	e := newTrapEnv(t, nil)
	e.h.events, e.h.conv = pub, pub // the real publisher is the sink
	t.Cleanup(func() { _ = pub.Close(context.Background()) })
	cid, rid, _ := e.trackedClick(t, "nx")
	e.get(contract.ConversionPixelPath + "?cid=" + cid + "&v=5&c=eur&id=c1")
	select {
	case m := <-msgs:
		var ev contract.ConversionEvent
		if err := json.Unmarshal(m.Data, &ev); err != nil {
			t.Fatal(err)
		}
		if ev.RequestID != rid || ev.Source != "pixel" || ev.OrgID != "org-1" || ev.LinkID != "link-nx" || ev.ConversionID != "c1" || ev.Value != 5 || ev.Currency != "EUR" {
			t.Fatalf("%+v", ev)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no conversion message on NATS")
	}
	st, err := js.Stream(ctx, contract.EventsStream)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetLastMsgForSubject(ctx, contract.ConversionSubject); err != nil {
		t.Fatalf("conversion not stored in the stream: %v", err)
	}
}
