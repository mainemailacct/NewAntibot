package config

import "testing"

func TestQUICCaptureConfig(t *testing.T) {
	base := map[string]string{"AB_IP_HASH_KEY": "k", "AB_TOKEN_KEY": "0123456789abcdef0123"}
	with := func(v string) map[string]string {
		m := map[string]string{"AB_QUIC_CAPTURE": v}
		for a, b := range base {
			m[a] = b
		}
		return m
	}
	c, err := LoadFrom(env(base))
	if err != nil || c.HTTP3.NoQUICCapture {
		t.Fatalf("unset: %v %+v", err, c.HTTP3)
	}
	if c, err = LoadFrom(env(with("1"))); err != nil || c.HTTP3.NoQUICCapture {
		t.Fatalf("1: %v %+v", err, c.HTTP3)
	}
	if c, err = LoadFrom(env(with("0"))); err != nil || !c.HTTP3.NoQUICCapture {
		t.Fatalf("0: %v %+v", err, c.HTTP3)
	}
	for _, v := range []string{"2", "true", "off"} {
		if _, err := LoadFrom(env(with(v))); err == nil {
			t.Fatalf("AB_QUIC_CAPTURE=%q accepted", v)
		}
	}
}
