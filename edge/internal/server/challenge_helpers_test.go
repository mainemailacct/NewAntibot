package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"antibot/decision/engine"
	"antibot/decision/signal"
	"antibot/edge/internal/challenge"
	"antibot/edge/internal/config"
	"antibot/internal/contract"
)

const (
	testChalJS     = "/* challenge */"
	testChalWorker = "/* worker */"
)

// writeChallengeBundle adds the challenge + worker files and a v2-style manifest entry to dir.
func writeChallengeBundle(t testing.TB, dir, buildID string) {
	t.Helper()
	writeChallengeBundleWith(t, dir, buildID, testChalJS, testChalWorker)
}

func writeChallengeBundleWith(t testing.TB, dir, buildID, chalJS, workerJS string) {
	t.Helper()
	sri := func(b string) string {
		s := sha512.Sum384([]byte(b))
		return "sha384-" + base64.StdEncoding.EncodeToString(s[:])
	}
	cf, wf := "challenge."+buildID+".js", "pow."+buildID+".worker.js"
	if err := os.WriteFile(filepath.Join(dir, cf), []byte(chalJS), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, wf), []byte(workerJS), 0o644); err != nil {
		t.Fatal(err)
	}
	mp := filepath.Join(dir, "manifest.json")
	raw, _ := os.ReadFile(mp)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	m["schemaVersion"] = 2
	m["challenge"] = map[string]any{"file": cf, "sri": sri(chalJS), "worker": wf, "workerSri": sri(workerJS)}
	out, _ := json.Marshal(m)
	if err := os.WriteFile(mp, out, 0o644); err != nil {
		t.Fatal(err)
	}
}

// chalEnv is a sensorEnv with a challenge bundle, low PoW difficulty and a scripted engine.
type chalEnv struct {
	*sensorEnv
	kobs *fakeKeyObserver

	chalFn func(rc *signal.RequestContext) engine.Action // challenge-phase action (default ALLOW)
}

type fakeKeyObserver struct {
	mu    sync.Mutex
	calls [][4]string
}

func (f *fakeKeyObserver) Observe(_ context.Context, kid, dh, ua, verdict string) error {
	f.mu.Lock()
	f.calls = append(f.calls, [4]string{kid, dh, ua, verdict})
	f.mu.Unlock()
	return nil
}
func (f *fakeKeyObserver) all() [][4]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][4]string(nil), f.calls...)
}

func newChalEnv(t *testing.T, mut func(*config.Config, *Options)) *chalEnv {
	t.Helper()
	kobs := &fakeKeyObserver{}
	se := newSensorEnv(t, func(c *config.Config, o *Options) {
		c.PowSHAMin, c.PowSHAMax, c.PowArgonMin, c.PowArgonMax = 6, 8, 2, 3
		o.KeyObserver = kobs
		if mut != nil {
			mut(c, o)
		}
	})
	writeChallengeBundle(t, se.dir, "b1a2c3")
	se.h.bundle.reload()
	return &chalEnv{sensorEnv: se, kobs: kobs}
}

// script sets the engine: request, sensor and challenge phase actions. CHALLENGE honours the
// policy like the real engine (none -> ALLOW, permissive interactive -> invisible).
func (e *chalEnv) script(req, sens engine.Action, chal func(rc *signal.RequestContext) engine.Action) {
	e.chalFn = chal
	e.eng.fn = func(rc *signal.RequestContext, p engine.Policy) engine.Decision {
		act := req
		switch rc.Phase {
		case signal.PhaseSensor:
			act = sens
		case signal.PhaseChallenge:
			act = engine.ActionAllow
			if e.chalFn != nil {
				act = e.chalFn(rc)
			}
		default:
			rc.Enrich.Country, rc.Enrich.Device.Type, rc.Enrich.Device.OS, rc.Enrich.Device.Browser = "CH", "desktop", "windows", "Chrome"
		}
		d := engine.Decision{RequestID: rc.RequestID, Action: act, Risk: 45, BotAction: p.BotAction, Phase: rc.Phase, EngineVersion: "fake",
			Contributions: []engine.Contribution{{SignalID: "l1.asn.datacenter", Layer: signal.LayerNetwork, Score: .5, Confidence: .8, Weight: 2, Points: .8, Detail: "dc"}}}
		if act == engine.ActionChallenge {
			switch {
			case p.ChallengeType == engine.ChallengeNone:
				d.Action = engine.ActionAllow
			case p.Mode == engine.ModePermissive && p.ChallengeType == engine.ChallengeInteractive:
				d.ChallengeType = engine.ChallengeInvisible
			default:
				d.ChallengeType = p.ChallengeType
			}
		}
		return d
	}
}

func (e *chalEnv) lastChal() *signal.RequestContext {
	e.eng.mu.Lock()
	defer e.eng.mu.Unlock()
	for i := len(e.eng.seen) - 1; i >= 0; i-- {
		if e.eng.seen[i].Phase == signal.PhaseChallenge {
			return e.eng.seen[i]
		}
	}
	return nil
}

// useReal routes the recording fake engine to a real engine (stub collectors).
func (e *chalEnv) useReal(eng engine.Engine) {
	e.eng.fn = func(rc *signal.RequestContext, p engine.Policy) engine.Decision {
		return eng.Decide(context.Background(), rc, p)
	}
}

func (e *chalEnv) powLink(slug, ctype string) *contract.LinkConfig {
	l := baseLink(slug)
	l.Protection.ChallengeType = ctype
	e.putLink(l)
	return l
}

// solve finds a nonce for the ticket (any alg), like the browser client would.
func solve(t testing.TB, key []byte, ticket string, now interface{ Unix() int64 }) uint64 {
	t.Helper()
	tk, err := contract.VerifyPowTicket(key, ticket, timeAt(now.Unix()-1))
	if err != nil {
		t.Fatalf("ticket: %v", err)
	}
	seed, err := contract.DecodePowSeed(tk.Seed)
	if err != nil {
		t.Fatal(err)
	}
	for n := uint64(0); n < 1<<26; n++ {
		if contract.PowCheckAlg(tk.Alg, seed, n, tk.Bits) {
			return n
		}
	}
	t.Fatal("no nonce found")
	return 0
}

// powPage is a parsed PoW page response.
type powPage struct {
	rec  *httptest.ResponseRecorder
	body string
	boot challenge.PowBoot
}

func parseBoot(t testing.TB, body string, into any) {
	t.Helper()
	m := bootRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no boot block in %.300s", body)
	}
	if err := json.Unmarshal([]byte(m[1]), into); err != nil {
		t.Fatal(err)
	}
}

func (e *chalEnv) getPow(t *testing.T, u string, mut ...func(*http.Request)) powPage {
	t.Helper()
	rec := e.get(u, mut...)
	if rec.Code != 200 {
		t.Fatalf("pow page %s: %d %s", u, rec.Code, body(rec))
	}
	p := powPage{rec: rec, body: body(rec)}
	parseBoot(t, p.body, &p.boot)
	return p
}

// toPow drives request -> sensor page -> collect and returns the PoW page the answer points to.
func (e *chalEnv) toPow(t *testing.T, slug string, payload string) (*page, powPage) {
	t.Helper()
	pg := e.loadPage(t, "/"+slug)
	res := e.collect(t, pg, payload)
	if !strings.HasPrefix(res.U, contract.PowPagePath+"?t=") {
		t.Fatalf("expected PoW url, got %q (%d)", res.U, res.rec.Code)
	}
	return pg, e.getPow(t, res.U, func(r *http.Request) {
		if pg.dev != nil {
			r.AddCookie(pg.dev)
		}
	})
}

// verifyBodyJSON builds a verify request body.
func verifyBodyJSON(ticket string, nonce uint64, extra map[string]any) string {
	m := map[string]any{"v": 1, "t": ticket, "n": contract.FormatPowNonce(nonce), "ms": 640, "h": 1000}
	for k, v := range extra {
		m[k] = v
	}
	b, _ := json.Marshal(m)
	return string(b)
}

type verifyResult struct {
	rec *httptest.ResponseRecorder
	U   string
	clr *http.Cookie
}

func (e *chalEnv) verify(path, raw string, dev *http.Cookie) verifyResult {
	rec := e.post(path, raw, func(r *http.Request) {
		if dev != nil {
			r.AddCookie(dev)
		}
	})
	var out struct{ U string }
	_ = json.Unmarshal([]byte(body(rec)), &out)
	return verifyResult{rec: rec, U: out.U, clr: cookieOf(rec, "__ab_clr")}
}

func (e *chalEnv) isDecoy(u string) bool { return strings.HasPrefix(u, e.cfg.DefaultDecoyURL) }

// device key helpers

type testKey struct {
	priv *ecdsa.PrivateKey
	jwk  signal.JWK
}

func newTestKey(t testing.TB) *testKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pad := func(b []byte) []byte { return append(make([]byte, 32-len(b)), b...) }
	return &testKey{priv: priv, jwk: signal.JWK{Kty: "EC", Crv: "P-256",
		X: base64.RawURLEncoding.EncodeToString(pad(priv.X.Bytes())), Y: base64.RawURLEncoding.EncodeToString(pad(priv.Y.Bytes()))}}
}

func (k *testKey) proof(t testing.TB, tid string) *signal.DeviceKey {
	t.Helper()
	h := sha256.Sum256([]byte(contract.KeySigDomain + tid))
	r, s, err := ecdsa.Sign(rand.Reader, k.priv, h[:])
	if err != nil {
		t.Fatal(err)
	}
	pad := func(b []byte) []byte { return append(make([]byte, 32-len(b)), b...) }
	sig := append(pad(r.Bytes()), pad(s.Bytes())...)
	j := k.jwk
	return &signal.DeviceKey{Kid: contract.Kid(j), JWK: &j, Sig: base64.RawURLEncoding.EncodeToString(sig)}
}

// withKeyAndL6 returns the sample payload extended with key and l6 members.
func withKeyAndL6(t testing.TB, base string, key *signal.DeviceKey, l6 map[string]any) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(base), &m); err != nil {
		t.Fatal(err)
	}
	if key != nil {
		m["key"] = key
	}
	if l6 != nil {
		m["l6"] = l6
	}
	b, _ := json.Marshal(m)
	return string(b)
}

func timeAt(unix int64) time.Time { return time.Unix(unix, 0) }

// removeChallengeEntry rewrites the manifest without the challenge entry and reloads the bundle.
func removeChallengeEntry(e *chalEnv) error {
	mp := filepath.Join(e.dir, "manifest.json")
	raw, err := os.ReadFile(mp)
	if err != nil {
		return err
	}
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	delete(m, "challenge")
	m["pad"] = strings.Repeat("x", 7) // size changes: the store re-reads
	out, _ := json.Marshal(m)
	if err := os.WriteFile(mp, out, 0o644); err != nil {
		return err
	}
	e.h.bundle.reload()
	return nil
}
