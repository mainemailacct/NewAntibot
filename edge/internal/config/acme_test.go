package config

import (
	"strings"
	"testing"
)

func TestACMEConfig(t *testing.T) {
	base := map[string]string{"AB_IP_HASH_KEY": "k", "AB_TOKEN_KEY": "0123456789abcdef0123"}
	with := func(kv ...string) map[string]string {
		m := map[string]string{}
		for k, v := range base {
			m[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	key := strings.Repeat("ab", 32)
	c, err := LoadFrom(env(base))
	if err != nil || c.ACME.Enabled || c.ACME.RatePerMin != 10 {
		t.Fatalf("defaults: %v %+v", err, c.ACME)
	}
	c, err = LoadFrom(env(with("AB_ACME_ENABLED", "1", "AB_ACME_AGREE", "1", "AB_ACME_STORAGE_KEY", key+","+strings.Repeat("cd", 32), "AB_ACME_CA", "https://x/dir")))
	if err != nil || !c.ACME.Enabled || len(c.ACME.StorageKeys) != 2 || c.ACME.CA != "https://x/dir" {
		t.Fatalf("enabled: %v %+v", err, c.ACME)
	}
	for name, m := range map[string]map[string]string{
		"no agree":    with("AB_ACME_ENABLED", "1", "AB_ACME_STORAGE_KEY", key),
		"no key":      with("AB_ACME_ENABLED", "1", "AB_ACME_AGREE", "1"),
		"short key":   with("AB_ACME_ENABLED", "1", "AB_ACME_AGREE", "1", "AB_ACME_STORAGE_KEY", "abcd"),
		"bad rate":    with("AB_ACME_RATE_PER_MIN", "0"),
		"rate not nr": with("AB_ACME_RATE_PER_MIN", "x"),
	} {
		if _, err := LoadFrom(env(m)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}
