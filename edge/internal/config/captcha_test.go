package config

import (
	"strings"
	"testing"
)

func loadWith(env map[string]string) (*Config, error) {
	base := map[string]string{"AB_IP_HASH_KEY": "ip-hash-key-0123456789", "AB_TOKEN_KEY": "token-key-0123456789ab"}
	for k, v := range env {
		base[k] = v
	}
	return LoadFrom(func(k string) string { return base[k] })
}

func TestCaptchaConfig(t *testing.T) {
	c, err := loadWith(nil)
	if err != nil || len(c.Captcha.Key) != 0 || !c.Captcha.EscalateInteractive || c.Captcha.VerifyURL != nil {
		t.Fatalf("defaults: %+v %v", c.Captcha, err)
	}
	c, err = loadWith(map[string]string{"AB_CAPTCHA_KEY": strings.Repeat("k", 32), "AB_ESCALATE_INTERACTIVE": "0", "AB_CAPTCHA_VERIFY_URL_TURNSTILE": "http://127.0.0.1:1/x"})
	if err != nil || c.Captcha.EscalateInteractive || c.Captcha.VerifyURL["turnstile"] == "" {
		t.Fatalf("set: %+v %v", c.Captcha, err)
	}
	for name, env := range map[string]map[string]string{
		"short key":        {"AB_CAPTCHA_KEY": "short"},
		"prod placeholder": {"AB_ENV": "prod", "AB_CAPTCHA_KEY": "dev-only-captcha-key-0123456789abcdef"},
		"prod override":    {"AB_ENV": "prod", "AB_CAPTCHA_VERIFY_URL_HCAPTCHA": "http://x.test/"},
		"bad override":     {"AB_CAPTCHA_VERIFY_URL_RECAPTCHA": "ftp://x"},
	} {
		if _, err := loadWith(env); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	if _, err := loadWith(map[string]string{"AB_ENV": "prod", "AB_CAPTCHA_KEY": strings.Repeat("a1", 24)}); err != nil {
		t.Errorf("a random prod key must load: %v", err)
	}
}
