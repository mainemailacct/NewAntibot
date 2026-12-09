package captcha

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

var fixedNow = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

// fake is a siteverify server answering with a canned body and recording the form it received.
type fake struct {
	srv  *httptest.Server
	form url.Values
	body map[string]any
	code int
	slow time.Duration
}

func newFake(t *testing.T) *fake {
	f := &fake{code: 200, body: map[string]any{}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.form = r.PostForm
		if f.slow > 0 {
			select {
			case <-time.After(f.slow):
			case <-r.Context().Done():
				return
			}
		}
		w.WriteHeader(f.code)
		_ = json.NewEncoder(w).Encode(f.body)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fake) ok(host string, ts time.Time) {
	f.body = map[string]any{"success": true, "hostname": host, "challenge_ts": ts.Format(time.RFC3339)}
}

func client(f *fake, dev bool) *Client {
	return &Client{URLs: map[string]string{"turnstile": f.srv.URL, "hcaptcha": f.srv.URL, "recaptcha": f.srv.URL}, Dev: dev, Now: func() time.Time { return fixedNow }}
}

func cfg(p string) OrgConfig {
	return OrgConfig{Provider: p, SiteKey: "sk", Secret: "topsecret", MinScore: 0.5, UseForInteractive: true}
}

func TestVerifySuccessSendsSecretResponseAndIdempotencyNoRemoteIP(t *testing.T) {
	f := newFake(t)
	f.ok("Example.COM", fixedNow.Add(-5*time.Second))
	r := client(f, false).Verify(context.Background(), cfg(ProviderTurnstile), "tok", "example.com", "cid1")
	if r.Status != StatusSolved {
		t.Fatalf("got %+v", r)
	}
	if f.form.Get("secret") != "topsecret" || f.form.Get("response") != "tok" || f.form.Get("idempotency_key") != "cid1" {
		t.Fatalf("form %v", f.form)
	}
	if _, has := f.form["remoteip"]; has {
		t.Fatal("remoteip must never be sent")
	}
	// hCaptcha / reCAPTCHA: no idempotency key
	r = client(f, false).Verify(context.Background(), cfg(ProviderHCaptcha), "tok", "example.com", "cid1")
	if r.Status != StatusSolved || f.form.Get("idempotency_key") != "" {
		t.Fatalf("hcaptcha %+v form %v", r, f.form)
	}
}

func TestVerifyFailureModes(t *testing.T) {
	cases := []struct {
		name   string
		body   map[string]any
		p      string
		dev    bool
		status string
		reason string
	}{
		{"success false", map[string]any{"success": false, "error-codes": []string{"invalid-input-response"}}, ProviderTurnstile, false, StatusFailed, ReasonRejected},
		{"wrong hostname", map[string]any{"success": true, "hostname": "evil.test", "challenge_ts": fixedNow.Format(time.RFC3339)}, ProviderTurnstile, false, StatusFailed, ReasonHostname},
		{"empty hostname prod", map[string]any{"success": true, "hostname": "", "challenge_ts": fixedNow.Format(time.RFC3339)}, ProviderHCaptcha, false, StatusFailed, ReasonHostname},
		{"empty hostname dev", map[string]any{"success": true, "hostname": "", "challenge_ts": fixedNow.Format(time.RFC3339)}, ProviderHCaptcha, true, StatusSolved, ""},
		{"test hostname prod", map[string]any{"success": true, "hostname": "example.com", "challenge_ts": fixedNow.Format(time.RFC3339)}, ProviderTurnstile, false, StatusFailed, ReasonHostname},
		{"test hostname dev", map[string]any{"success": true, "hostname": "example.com", "challenge_ts": fixedNow.Format(time.RFC3339)}, ProviderTurnstile, true, StatusSolved, ""},
		{"stale ts", map[string]any{"success": true, "hostname": "h.test", "challenge_ts": fixedNow.Add(-301 * time.Second).Format(time.RFC3339)}, ProviderTurnstile, false, StatusFailed, ReasonStale},
		{"missing ts", map[string]any{"success": true, "hostname": "h.test"}, ProviderRecaptchaV2, false, StatusFailed, ReasonStale},
		{"v3 low score", map[string]any{"success": true, "hostname": "h.test", "challenge_ts": fixedNow.Format(time.RFC3339), "action": "ab_challenge", "score": 0.3}, ProviderRecaptchaV3, false, StatusFailed, ReasonLowScore},
		{"v3 wrong action", map[string]any{"success": true, "hostname": "h.test", "challenge_ts": fixedNow.Format(time.RFC3339), "action": "login", "score": 0.9}, ProviderRecaptchaV3, false, StatusFailed, ReasonAction},
		{"v3 ok", map[string]any{"success": true, "hostname": "h.test", "challenge_ts": fixedNow.Format(time.RFC3339), "action": "ab_challenge", "score": 0.9}, ProviderRecaptchaV3, false, StatusSolved, ""},
		{"v3 no score", map[string]any{"success": true, "hostname": "h.test", "challenge_ts": fixedNow.Format(time.RFC3339), "action": "ab_challenge"}, ProviderRecaptchaV3, false, StatusFailed, ReasonLowScore},
		{"bad secret is an error", map[string]any{"success": false, "error-codes": []string{"invalid-input-secret"}}, ProviderTurnstile, false, StatusError, "bad_secret"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFake(t)
			f.body = c.body
			r := client(f, c.dev).Verify(context.Background(), cfg(c.p), "tok", "h.test", "c")
			if r.Status != c.status || r.Reason != c.reason {
				t.Fatalf("got %+v want %s/%s", r, c.status, c.reason)
			}
		})
	}
}

func TestVerifyV3ScoreReturned(t *testing.T) {
	f := newFake(t)
	f.body = map[string]any{"success": true, "hostname": "h.test", "challenge_ts": fixedNow.Format(time.RFC3339), "action": "ab_challenge", "score": 0.7}
	r := client(f, false).Verify(context.Background(), cfg(ProviderRecaptchaV3), "tok", "h.test", "c")
	if r.Score != 0.7 || !r.HasScore {
		t.Fatalf("%+v", r)
	}
}

func TestVerifyErrors(t *testing.T) {
	f := newFake(t)
	f.code = 503
	if r := client(f, false).Verify(context.Background(), cfg(ProviderTurnstile), "tok", "h.test", "c"); r.Status != StatusError {
		t.Fatalf("5xx: %+v", r)
	}
	f.code = 200
	f.slow = 4 * time.Second
	start := time.Now()
	if r := client(f, false).Verify(context.Background(), cfg(ProviderTurnstile), "tok", "h.test", "c"); r.Status != StatusError || r.Reason != "network" {
		t.Fatalf("timeout: %+v", r)
	}
	if d := time.Since(start); d > 3500*time.Millisecond {
		t.Fatalf("timeout took %v", d)
	}
	f.srv.Close()
	if r := client(f, false).Verify(context.Background(), cfg(ProviderTurnstile), "tok", "h.test", "c"); r.Status != StatusError {
		t.Fatalf("closed: %+v", r)
	}
	if r := client(f, false).Verify(context.Background(), cfg(ProviderTurnstile), "", "h.test", "c"); r.Status != StatusFailed || r.Reason != ReasonNoToken {
		t.Fatalf("empty token: %+v", r)
	}
}

func TestEncryptDecryptRoundTripAndTamper(t *testing.T) {
	key, err := DeriveKey([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	enc, err := Encrypt(key, make([]byte, 12), "s3cret")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Decrypt(key, enc); err != nil || got != "s3cret" {
		t.Fatalf("%q %v", got, err)
	}
	other, _ := DeriveKey([]byte("another-another-another-another-0"))
	if _, err := Decrypt(other, enc); err == nil {
		t.Fatal("wrong key must fail")
	}
	if _, err := Decrypt(key, enc[:len(enc)-2]+"AA"); err == nil {
		t.Fatal("tamper must fail")
	}
	if _, err := Decrypt(key, "v2.a.b.c"); err == nil {
		t.Fatal("format must fail")
	}
}

// TestDecryptsNodeVector pins the cross-language format: a value produced by the API's AES-256-GCM helper
// (key = HKDF-SHA256(secret, salt "antibot-v1", info "captcha-secret-v1")).
func TestDecryptsNodeVector(t *testing.T) {
	key, _ := DeriveKey([]byte("0123456789abcdef0123456789abcdef"))
	got, err := Decrypt(key, nodeVector)
	if err != nil || got != "vector-secret" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestStoreReadsDecryptsAndCaches(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	master := []byte("0123456789abcdef0123456789abcdef")
	key, _ := DeriveKey(master)
	enc, _ := Encrypt(key, make([]byte, 12), "sekrit")
	put := func(v map[string]any) {
		b, _ := json.Marshal(v)
		mr.Set(OrgCfgKey+"org1", string(b))
	}
	put(map[string]any{"v": 1, "provider": "hcaptcha", "siteKey": "SK", "secretEnc": enc, "minScore": 0.7, "useForInteractive": false})
	s := NewStore(rdb, master, time.Minute)
	now := time.Now()
	s.now = func() time.Time { return now }
	c := s.Get(context.Background(), "org1")
	if c.Provider != ProviderHCaptcha || c.Secret != "sekrit" || c.SiteKey != "SK" || c.MinScore != 0.7 || c.UseForInteractive || !c.Enabled() {
		t.Fatalf("%+v", c)
	}
	// cached: removing the key does not change the answer until the TTL passes
	mr.Del(OrgCfgKey + "org1")
	if s.Get(context.Background(), "org1").Provider != ProviderHCaptcha {
		t.Fatal("cache")
	}
	now = now.Add(2 * time.Minute)
	if s.Get(context.Background(), "org1").Provider != ProviderNone {
		t.Fatal("expired entry must re-read and fall back to none")
	}
	// no key, junk, wrong key
	if NewStore(rdb, nil, time.Minute).Get(context.Background(), "org1").Provider != ProviderNone {
		t.Fatal("no AB_CAPTCHA_KEY = none")
	}
	put(map[string]any{"v": 1, "provider": "turnstile", "siteKey": "x", "secretEnc": "v1.junk"})
	s2 := NewStore(rdb, master, time.Minute)
	if s2.Get(context.Background(), "org1").Provider != ProviderNone {
		t.Fatal("undecryptable = none")
	}
	if got := strconv.Itoa(len(s2.m)); got != "1" {
		t.Fatal(got)
	}
}

// Produced with api/src/lib/crypto.ts encryptSecret (node:crypto) for iv 000102..0b.
const nodeVector = "v1.AAECAwQFBgcICQoL.CxaK-OX7KYhw46eh_BCoZQ.oNb9T-pv5vHMqU14uA"
