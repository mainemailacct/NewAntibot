package server

import (
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/redis/go-redis/v9"

	"antibot/decision/engine"
	"antibot/decision/signal"
	"antibot/edge/internal/config"
	"antibot/internal/contract"
)

// samplePayload is the "chrome-windows" plaintext of contracts/test-vectors/sensor-envelope.json.
func samplePayload(t testing.TB) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "contracts", "test-vectors", "sensor-envelope.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Cases []struct{ Name, Plaintext string } `json:"cases"`
	}
	if err := json.Unmarshal(raw, &v); err != nil || len(v.Cases) == 0 {
		t.Fatalf("vectors: %v", err)
	}
	return v.Cases[0].Plaintext
}

// writeBundle writes a fake sensor bundle (manifest + tiny script) into dir.
func writeBundle(t testing.TB, dir, buildID, js string) {
	t.Helper()
	file := "sensor." + buildID + ".js"
	if err := os.WriteFile(filepath.Join(dir, file), []byte(js), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha512.Sum384([]byte(js))
	m, _ := json.Marshal(map[string]any{
		"buildId": buildID, "file": file, "sri": "sha384-" + base64.StdEncoding.EncodeToString(sum[:]),
		"schemaVersion": 1, "createdAt": "2026-11-27T00:00:00Z",
	})
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), m, 0o644); err != nil {
		t.Fatal(err)
	}
}

type obsCall struct{ dh, iph, verdict string }

type fakeObserver struct {
	mu    sync.Mutex
	calls []obsCall
}

func (f *fakeObserver) Observe(_ context.Context, dh, iph, verdict string) error {
	f.mu.Lock()
	f.calls = append(f.calls, obsCall{dh, iph, verdict})
	f.mu.Unlock()
	return nil
}
func (f *fakeObserver) all() []obsCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]obsCall(nil), f.calls...)
}

// sensorEnv is an env with a fake sensor bundle and an observer.
type sensorEnv struct {
	*env
	dir string
	obs *fakeObserver
}

func newSensorEnv(t *testing.T, mut func(*config.Config, *Options)) *sensorEnv {
	t.Helper()
	dir := t.TempDir()
	writeBundle(t, dir, "b1a2c3", "/* fake sensor */")
	obs := &fakeObserver{}
	e := newEnv(t, func(c *config.Config, o *Options) {
		c.SensorDir = dir
		c.FPHashKey = []byte("test-fp-hash-key-0123456789")
		c.DevDebug = true
		o.Observer = obs
		if mut != nil {
			mut(c, o)
		}
	})
	return &sensorEnv{env: e, dir: dir, obs: obs}
}

// phased scripts the fake engine: request-phase and sensor-phase actions.
// The request phase also plays the enricher (CH / mobile) and returns one prior signal.
func (e *sensorEnv) phased(req, sens engine.Action) {
	e.eng.fn = func(rc *signal.RequestContext, p engine.Policy) engine.Decision {
		if rc.Phase == signal.PhaseSensor {
			return engine.Decision{RequestID: rc.RequestID, Action: sens, Risk: 20, BotAction: p.BotAction, Phase: signal.PhaseSensor, EngineVersion: "fake"}
		}
		rc.Enrich.Country, rc.Enrich.Device.Type, rc.Enrich.Device.OS = "CH", "mobile", "ios"
		d := engine.Decision{RequestID: rc.RequestID, Action: req, Risk: 40, BotAction: p.BotAction, EngineVersion: "fake",
			Contributions: []engine.Contribution{{SignalID: "l1.asn.datacenter", Layer: signal.LayerNetwork, Score: .5, Confidence: .8, Weight: 2, Points: .8, Detail: "dc"}}}
		return d
	}
}

type page struct {
	rec    *httptest.ResponseRecorder
	body   string
	ticket string
	key    string
	stun   *string
	nonce  string
	dev    *http.Cookie
}

var (
	bootRe   = regexp.MustCompile(`<script id="ab-boot" type="application/json">(.*?)</script>`)
	nonceRe  = regexp.MustCompile(`<script nonce="([^"]+)" src=`)
	secondOf = func(a []string, i int) string { return a[i] }
)

// loadPage GETs the link and parses the sensor page.
func (e *sensorEnv) loadPage(t *testing.T, target string, mut ...func(*http.Request)) *page {
	t.Helper()
	rec := e.get(target, mut...)
	if rec.Code != 200 {
		t.Fatalf("sensor page expected, got %d (%s)", rec.Code, rec.Header().Get("Location"))
	}
	p := &page{rec: rec, body: body(rec), dev: cookieOf(rec, "__ab_id")}
	m := bootRe.FindStringSubmatch(p.body)
	if m == nil {
		t.Fatalf("no boot block in %s", p.body)
	}
	var b contract.SensorBootstrap
	if err := json.Unmarshal([]byte(secondOf(m, 1)), &b); err != nil {
		t.Fatal(err)
	}
	p.ticket, p.key, p.stun = b.T, b.K, b.S
	if n := nonceRe.FindStringSubmatch(p.body); n != nil {
		p.nonce = n[1]
	}
	return p
}

func (e *sensorEnv) tid(t *testing.T, ticket string) string {
	t.Helper()
	tk, err := contract.VerifyTicket(e.cfg.TokenKey, ticket, e.now)
	if err != nil {
		t.Fatalf("ticket: %v", err)
	}
	return tk.TID
}

// envelope seals payload for the page's ticket (valid encrypted envelope).
func (e *sensorEnv) envelope(t *testing.T, ticket, payload string) string {
	t.Helper()
	tid := e.tid(t, ticket)
	env, err := contract.SealEnvelope(contract.DeriveSensorKey(e.cfg.TokenKey, tid), tid, []byte("0123456789ab"), []byte(payload))
	if err != nil {
		t.Fatal(err)
	}
	env.T = ticket
	b, _ := json.Marshal(env)
	return string(b)
}

// collectResult is a decoded collect answer.
type collectResult struct {
	rec *httptest.ResponseRecorder
	U   string
	clr *http.Cookie
}

func (e *sensorEnv) collectRaw(raw string, mut ...func(*http.Request)) collectResult {
	rec := e.post(contract.SensorCollectPath, raw, mut...)
	var out struct{ U string }
	_ = json.Unmarshal([]byte(body(rec)), &out)
	return collectResult{rec: rec, U: out.U, clr: cookieOf(rec, "__ab_clr")}
}

// collect posts a valid envelope with the page's device cookie.
func (e *sensorEnv) collect(t *testing.T, p *page, payload string, mut ...func(*http.Request)) collectResult {
	t.Helper()
	withDev := func(r *http.Request) {
		if p.dev != nil {
			r.AddCookie(p.dev)
		}
	}
	return e.collectRaw(e.envelope(t, p.ticket, payload), append([]func(*http.Request){withDev}, mut...)...)
}

// fetchJS fetches the sensor script like the browser does (with the device cookie).
func (e *sensorEnv) fetchJS(p *page, inm string) *httptest.ResponseRecorder {
	return e.get("/__ab/s/b1a2c3.js", func(r *http.Request) {
		if p.dev != nil {
			r.AddCookie(p.dev)
		}
		if inm != "" {
			r.Header.Set("If-None-Match", inm)
		}
	})
}

func (e *sensorEnv) eventsFor(rid string) []*contract.DecisionEvent {
	var out []*contract.DecisionEvent
	for _, ev := range e.sink.all() {
		if ev.RequestID == rid {
			out = append(out, ev)
		}
	}
	return out
}

func (e *sensorEnv) sensorRC() *signal.RequestContext {
	e.eng.mu.Lock()
	defer e.eng.mu.Unlock()
	for i := len(e.eng.seen) - 1; i >= 0; i-- {
		if e.eng.seen[i].Phase == signal.PhaseSensor {
			return e.eng.seen[i]
		}
	}
	return nil
}

func (e *sensorEnv) countSensorCalls() int {
	e.eng.mu.Lock()
	defer e.eng.mu.Unlock()
	n := 0
	for _, rc := range e.eng.seen {
		if rc.Phase == signal.PhaseSensor {
			n++
		}
	}
	return n
}

// failSnapshotSet makes every SET of a sensor snapshot fail (ticket store outage).
type failSet struct{ redis.Hook }

func (failSet) DialHook(next redis.DialHook) redis.DialHook { return next }
func (failSet) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		if strings.EqualFold(cmd.Name(), "set") && len(cmd.Args()) > 1 {
			if k, _ := cmd.Args()[1].(string); strings.HasPrefix(k, "ab:sensor:t:") {
				return context.DeadlineExceeded
			}
		}
		return next(ctx, cmd)
	}
}
func (failSet) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

type configT = config.Config

func stdB64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
