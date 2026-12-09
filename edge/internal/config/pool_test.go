package config

import "testing"

func TestPoolConfig(t *testing.T) {
	base := map[string]string{"AB_IP_HASH_KEY": "k", "AB_TOKEN_KEY": "0123456789abcdef0123"}
	c, err := LoadFrom(env(base))
	if err != nil || len(c.Pool.Key) != 0 || c.Pool.MinOrgs != 3 || c.Pool.MaxPerOrgMin != 600 {
		t.Fatalf("defaults: %v %+v", err, c.Pool)
	}
	with := func(k, v string) map[string]string {
		m := map[string]string{}
		for a, b := range base {
			m[a] = b
		}
		m[k] = v
		return m
	}
	if c, err = LoadFrom(env(with("AB_POOL_KEY", "0123456789abcdefXYZ"))); err != nil || len(c.Pool.Key) == 0 {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"AB_POOL_KEY": "short", "AB_POOL_MIN_ORGS": "1", "AB_POOL_MAX_PER_ORG_MIN": "0"} {
		if _, err := LoadFrom(env(with(k, v))); err == nil {
			t.Fatalf("%s=%s accepted", k, v)
		}
	}
}

func TestPoolKeyPlaceholderRejectedInProd(t *testing.T) {
	m := map[string]string{"AB_IP_HASH_KEY": "k", "AB_TOKEN_KEY": "0123456789abcdef0123"}
	for _, key := range []string{"dev-only-pool-key-change-me-0123456789", "Prod-CHANGE-ME-0123456789abcdef", "DEV-ONLY-0123456789abcdef"} {
		m["AB_POOL_KEY"] = key
		m["AB_ENV"] = "dev"
		if _, err := LoadFrom(env(m)); err != nil {
			t.Fatalf("dev must accept %q: %v", key, err)
		}
		m["AB_ENV"] = "prod"
		if _, err := LoadFrom(env(m)); err == nil {
			t.Fatalf("prod accepted placeholder %q", key)
		}
	}
	m["AB_ENV"] = "prod"
	m["AB_POOL_KEY"] = "0123456789abcdefXYZ"
	if _, err := LoadFrom(env(m)); err != nil {
		t.Fatalf("prod rejected a real key: %v", err)
	}
}
