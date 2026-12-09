package l7challenge

import (
	"context"
	"testing"

	"antibot/decision/signal"
)

func run(attrs map[string]string) map[string]signal.Signal {
	s, _ := New().Collect(context.Background(), &signal.RequestContext{Phase: signal.PhaseChallenge, Attrs: attrs})
	m := map[string]signal.Signal{}
	for _, x := range s {
		m[x.ID] = x
	}
	return m
}

func TestStatuses(t *testing.T) {
	if m := run(map[string]string{"pow_status": "solved"}); len(m) != 1 || m[IDPowSolved].Score != 1 {
		t.Fatalf("%v", m)
	}
	if _, ok := run(map[string]string{"pow_status": "failed"})[IDPowFailed]; !ok {
		t.Fatal("failed")
	}
	if len(run(map[string]string{"pow_status": "missing", "puzzle_status": "missing", "key_status": "absent"})) != 0 {
		t.Fatal("missing/absent are neutral")
	}
	if _, ok := run(map[string]string{"puzzle_status": "solved"})[IDPuzzleSolved]; !ok {
		t.Fatal("puzzle solved")
	}
	if _, ok := run(map[string]string{"puzzle_status": "failed"})[IDPuzzleFailed]; !ok {
		t.Fatal("puzzle failed")
	}
	if s := run(map[string]string{"key_status": "invalid"})[IDKeyInvalid]; s.Veto != signal.VetoBot {
		t.Fatal("key invalid must veto")
	}
	if len(run(map[string]string{"key_status": "ok", "kid": "x"})) != 0 {
		t.Fatal("ok key emits nothing here")
	}
	if _, ok := run(map[string]string{"pat": "valid"})[IDPATValid]; !ok {
		t.Fatal("pat")
	}
	if s, _ := New().Collect(context.Background(), nil); s != nil {
		t.Fatal("nil rc")
	}
}

func TestTooFastTable(t *testing.T) {
	// bits 21 sha256: expected = 2^21/2e6 s = 1048.6 ms.
	cases := []struct {
		alg, bits, elapsed string
		want               string // "none" | "partial" | "full"
	}{
		{"sha256", "21", "1000", "none"},
		{"sha256", "21", "200", "none"},
		{"sha256", "21", "20", "none"}, // ratio 0.019 < 0.02: barely, strength ~0.0
		{"sha256", "21", "10", "partial"},
		{"sha256", "21", "1", "full"},
		{"sha256", "17", "1", "none"},   // expected 65 ms < 200 ms
		{"sha256", "19", "0", "full"},   // expected 262 ms
		{"argon2id", "5", "10", "none"}, // expected 64 ms
		{"argon2id", "8", "0", "full"},  // expected 512 ms
		{"sha256", "bad", "1", "none"},
	}
	for _, c := range cases {
		m := run(map[string]string{"pow_status": "solved", "pow_alg": c.alg, "pow_bits": c.bits, "pow_elapsed_ms": c.elapsed})
		s, ok := m[IDPowTooFast]
		got := "none"
		switch {
		case ok && s.Score >= 1:
			got = "full"
		case ok && s.Score > 0:
			got = "partial"
		}
		if c.elapsed == "20" && c.bits == "21" { // boundary: accept none or partial-near-zero
			if ok && s.Score > 0.1 {
				t.Errorf("%v: boundary score %v", c, s.Score)
			}
			continue
		}
		if got != c.want {
			t.Errorf("%v: got %s (%v)", c, got, s.Score)
		}
	}
}

func TestMeta(t *testing.T) {
	c := New()
	if !signal.IsInline(c) || !signal.RunsIn(c, signal.PhaseChallenge) || !signal.RunsIn(c, signal.PhaseSensor) || signal.RunsIn(c, signal.PhaseRequest) {
		t.Fatal("meta")
	}
}

func BenchmarkCollect(b *testing.B) {
	rc := &signal.RequestContext{Attrs: map[string]string{"pow_status": "solved", "pow_alg": "sha256", "pow_bits": "21", "pow_elapsed_ms": "900", "key_status": "ok", "puzzle_status": "solved"}}
	c := New()
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		_, _ = c.Collect(ctx, rc)
	}
}

func TestCaptchaSignals(t *testing.T) {
	solved := run(map[string]string{"captcha_status": "solved", "captcha_provider": "turnstile"})
	if len(solved) != 1 || solved[IDCaptchaSolved].Score != 1 {
		t.Fatalf("solved: %v", solved)
	}
	failed := run(map[string]string{"captcha_status": "failed", "captcha_reason": "rejected"})
	if len(failed) != 1 || failed[IDCaptchaFailed].Score != 1 {
		t.Fatalf("failed: %v", failed)
	}
	low := run(map[string]string{"captcha_status": "failed", "captcha_reason": "low_score", "captcha_score": "0.3"})
	if len(low) != 1 || low[IDCaptchaLowScore].Score != 1 {
		t.Fatalf("low score replaces failed: %v", low)
	}
	if m := run(map[string]string{"captcha_status": "error", "captcha_provider": "hcaptcha"}); len(m) != 0 {
		t.Fatalf("a provider error is neutral (fail-open): %v", m)
	}
	weights := map[string]float64{}
	for _, d := range Defs() {
		weights[d.ID] = d.DefaultWeight
	}
	if weights[IDCaptchaSolved] != 0 || weights[IDCaptchaFailed] != 3.0 || weights[IDCaptchaLowScore] != 2.0 {
		t.Fatalf("weights: %v", weights)
	}
}
