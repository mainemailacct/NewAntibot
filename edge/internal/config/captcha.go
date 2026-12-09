package config

import (
	"errors"
	"net/url"
	"strings"
)

// CaptchaConfig is the external CAPTCHA configuration (architecture 18.2, 18.3).
type CaptchaConfig struct {
	// Key is AB_CAPTCHA_KEY, the input of the HKDF that derives the org-secret decryption key.
	// Empty = providers cannot be configured and every org behaves as provider "none".
	Key []byte
	// VerifyURL overrides the siteverify endpoint per provider family ("turnstile", "hcaptcha",
	// "recaptcha"); dev only (AB_CAPTCHA_VERIFY_URL_*), used by tests with a fake server.
	VerifyURL map[string]string
	// EscalateInteractive is AB_ESCALATE_INTERACTIVE (default 1): the interactive step after a solved PoW
	// when automation was detected (architecture 18.3).
	EscalateInteractive bool
}

// loadCaptcha reads AB_CAPTCHA_KEY, AB_CAPTCHA_VERIFY_URL_* and AB_ESCALATE_INTERACTIVE.
func loadCaptcha(get func(k, def string) string, env string, errs *[]error) CaptchaConfig {
	c := CaptchaConfig{Key: []byte(get("AB_CAPTCHA_KEY", "")), EscalateInteractive: truthy(get("AB_ESCALATE_INTERACTIVE", "1"))}
	if len(c.Key) > 0 && len(c.Key) < 32 {
		*errs = append(*errs, errors.New("AB_CAPTCHA_KEY must be at least 32 characters"))
	}
	if lk := strings.ToLower(string(c.Key)); env == "prod" && (strings.Contains(lk, "dev-only") || strings.Contains(lk, "change-me")) {
		*errs = append(*errs, errors.New("AB_CAPTCHA_KEY is a placeholder (contains dev-only or change-me); set a random key (openssl rand -hex 24) when AB_ENV=prod"))
	}
	for _, p := range []string{"turnstile", "hcaptcha", "recaptcha"} {
		name := "AB_CAPTCHA_VERIFY_URL_" + strings.ToUpper(p)
		v := get(name, "")
		if v == "" {
			continue
		}
		if env != "dev" {
			*errs = append(*errs, errors.New(name+" is only allowed when AB_ENV=dev"))
			continue
		}
		if u, err := url.Parse(v); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			*errs = append(*errs, errors.New(name+" must be an http(s) URL"))
			continue
		}
		if c.VerifyURL == nil {
			c.VerifyURL = map[string]string{}
		}
		c.VerifyURL[p] = v
	}
	return c
}
