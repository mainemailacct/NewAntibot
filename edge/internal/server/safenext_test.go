package server

import "testing"

// T-055: the dev as-ip redirect target is a same-site absolute path; the old character set contained the letter "r" instead of CR.
func TestSafeNext(t *testing.T) {
	for in, want := range map[string]string{
		"/ok": "/ok", "/redirect/x?a=1": "/redirect/x?a=1", "": "/", "//evil.example": "/", "https://evil.example": "/",
		"/\\evil.example": "/", "/a\r\nSet-Cookie: x=1": "/", "/a\tb": "/", "evil": "/",
	} {
		if got := safeNext(in); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", in, got, want)
		}
	}
}
