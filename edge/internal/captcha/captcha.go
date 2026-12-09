// Package captcha implements the external CAPTCHA provider support of the edge
// (architecture 18.2): the per-organisation setting read from Redis (the secret
// is stored AES-256-GCM encrypted and only decrypted here), and the server-side
// siteverify client with the hostname, freshness and score rules.
package captcha

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

// Providers (CaptchaProvider enum).
const (
	ProviderNone        = "none"
	ProviderTurnstile   = "turnstile"
	ProviderHCaptcha    = "hcaptcha"
	ProviderRecaptchaV2 = "recaptcha_v2"
	ProviderRecaptchaV3 = "recaptcha_v3"
)

// Action is the reCAPTCHA v3 action every challenge page requests and every verification requires.
const Action = "ab_challenge"

// OrgCfgKey is the Redis key prefix of the org setting: ab:orgcfg:captcha:{orgId}.
const OrgCfgKey = "ab:orgcfg:captcha:"

const (
	kdfSalt    = "antibot-v1"
	kdfPurpose = "captcha-secret-v1"
)

// OrgConfig is the decrypted per-org setting. The zero value is provider "none".
type OrgConfig struct {
	Provider          string
	SiteKey           string
	Secret            string
	MinScore          float64
	UseForInteractive bool
}

// Enabled reports whether the org has a usable provider.
func (c OrgConfig) Enabled() bool {
	return c.Provider != "" && c.Provider != ProviderNone && c.SiteKey != "" && c.Secret != ""
}

// Family returns the provider family used for the siteverify endpoint and metrics: turnstile, hcaptcha or recaptcha.
func Family(provider string) string {
	switch provider {
	case ProviderTurnstile:
		return "turnstile"
	case ProviderHCaptcha:
		return "hcaptcha"
	case ProviderRecaptchaV2, ProviderRecaptchaV3:
		return "recaptcha"
	}
	return ""
}

// DeriveKey derives the AES-256 key from AB_CAPTCHA_KEY (HKDF-SHA256, salt "antibot-v1", purpose "captcha-secret-v1");
// identical to the API's deriveKey.
func DeriveKey(secret []byte) ([]byte, error) {
	if len(secret) == 0 {
		return nil, errors.New("captcha: empty key")
	}
	return hkdf.Key(sha256.New, secret, []byte(kdfSalt), kdfPurpose, 32)
}

var b64 = base64.RawURLEncoding

// Decrypt opens a `v1.<iv>.<tag>.<ct>` value (base64url parts) produced by the API.
func Decrypt(key []byte, enc string) (string, error) {
	p := strings.Split(enc, ".")
	if len(p) != 4 || p[0] != "v1" {
		return "", errors.New("captcha: unsupported ciphertext format")
	}
	iv, err1 := b64.DecodeString(p[1])
	tag, err2 := b64.DecodeString(p[2])
	ct, err3 := b64.DecodeString(p[3])
	if err1 != nil || err2 != nil || err3 != nil || len(iv) != 12 || len(tag) != 16 {
		return "", errors.New("captcha: malformed ciphertext")
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	g, err := cipher.NewGCM(blk)
	if err != nil {
		return "", err
	}
	pt, err := g.Open(nil, iv, append(ct, tag...), nil)
	if err != nil {
		return "", errors.New("captcha: decryption failed")
	}
	return string(pt), nil
}

// Encrypt produces the API's ciphertext format (used by tests and tooling).
func Encrypt(key []byte, iv []byte, plaintext string) (string, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	g, err := cipher.NewGCM(blk)
	if err != nil {
		return "", err
	}
	sealed := g.Seal(nil, iv, []byte(plaintext), nil)
	n := len(sealed) - 16
	return "v1." + b64.EncodeToString(iv) + "." + b64.EncodeToString(sealed[n:]) + "." + b64.EncodeToString(sealed[:n]), nil
}

type published struct {
	V                 int      `json:"v"`
	Provider          string   `json:"provider"`
	SiteKey           *string  `json:"siteKey"`
	SecretEnc         string   `json:"secretEnc"`
	MinScore          *float64 `json:"minScore"`
	UseForInteractive *bool    `json:"useForInteractive"`
}

// Store resolves an org's CAPTCHA setting from ab:orgcfg:captcha:{orgId} through a small TTL cache.
// Any problem (no key, absent key, unreadable JSON, failed decryption, Redis error without a stale value) yields provider "none".
type Store struct {
	rdb redis.UniversalClient
	key []byte
	ttl time.Duration
	now func() time.Time
	mu  sync.Mutex
	m   map[string]entry
}

type entry struct {
	cfg OrgConfig
	exp time.Time
}

const maxEntries = 10_000

// NewStore returns a Store. captchaKey is AB_CAPTCHA_KEY; empty disables every org. ttl defaults to 15 s.
func NewStore(rdb redis.UniversalClient, captchaKey []byte, ttl time.Duration) *Store {
	s := &Store{rdb: rdb, ttl: ttl, now: time.Now, m: map[string]entry{}}
	if s.ttl <= 0 {
		s.ttl = 15 * time.Second
	}
	if len(captchaKey) > 0 {
		if k, err := DeriveKey(captchaKey); err == nil {
			s.key = k
		}
	}
	return s
}

// Get returns the org's setting (never nil-erroring: provider "none" on any problem).
func (s *Store) Get(ctx context.Context, orgID string) OrgConfig {
	if s == nil || s.key == nil || orgID == "" {
		return OrgConfig{Provider: ProviderNone}
	}
	now := s.now()
	s.mu.Lock()
	e, ok := s.m[orgID]
	s.mu.Unlock()
	if ok && now.Before(e.exp) {
		return e.cfg
	}
	cfg := OrgConfig{Provider: ProviderNone}
	cctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	raw, err := s.rdb.Get(cctx, OrgCfgKey+orgID).Bytes()
	cancel()
	switch {
	case err == nil:
		cfg = s.parse(raw)
	case !errors.Is(err, redis.Nil) && ok:
		cfg = e.cfg // keep the stale value on a Redis error
	}
	s.mu.Lock()
	if len(s.m) >= maxEntries {
		clear(s.m)
	}
	s.m[orgID] = entry{cfg: cfg, exp: now.Add(s.ttl)}
	s.mu.Unlock()
	return cfg
}

func (s *Store) parse(raw []byte) OrgConfig {
	none := OrgConfig{Provider: ProviderNone}
	var p published
	if json.Unmarshal(raw, &p) != nil || p.V != 1 || Family(p.Provider) == "" || p.SiteKey == nil || p.SecretEnc == "" {
		return none
	}
	secret, err := Decrypt(s.key, p.SecretEnc)
	if err != nil || secret == "" {
		return none
	}
	c := OrgConfig{Provider: p.Provider, SiteKey: *p.SiteKey, Secret: secret, MinScore: 0.5, UseForInteractive: true}
	if p.MinScore != nil && *p.MinScore >= 0 && *p.MinScore <= 1 {
		c.MinScore = *p.MinScore
	}
	if p.UseForInteractive != nil {
		c.UseForInteractive = *p.UseForInteractive
	}
	if !c.Enabled() {
		return none
	}
	return c
}
