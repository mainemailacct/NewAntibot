package h2fp

import (
	"strings"
	"testing"

	"antibot/decision/fingerprint/h2fp/h2fptest"
	"antibot/decision/signal"
)

// Exact Akamai fingerprints of the committed real-client captures.
var wantAkamai = map[string]string{
	"playwright-chromium-headed":   "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p",
	"playwright-chromium-headless": "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p",
	"edge-host":                    "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p",
	"playwright-firefox":           "1:65536;2:0;4:131072;5:16384|12517377|0|m,p,a,s",
	"curl-http2":                   "3:100;4:65536;2:0|1048510465|0|m,s,a,p",
	"node-fetch":                   "2:0;4:262144|458753|0|a,m,p,s",
	"python-httpx":                 "1:4096;2:0;4:65535;5:16384;3:100;6:65536|16777216|0|m,a,s,p",
	"go-x-net-http2":               "2:0;4:4194304;5:16384;6:10485760|1073741824|0|a,m,p,s",
}

func TestAkamaiFixtures(t *testing.T) {
	labels, err := h2fptest.Labels()
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) < 7 {
		t.Fatalf("need >= 7 captures, have %d", len(labels))
	}
	for _, l := range labels {
		want, ok := wantAkamai[l]
		if !ok {
			t.Errorf("no expected value for capture %s", l)
			continue
		}
		c, err := h2fptest.Load(l)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Akamai(c.H2().Frames, c.PseudoOrder)
		if err != nil {
			t.Fatalf("%s: %v", l, err)
		}
		if got != want {
			t.Errorf("%s: got %q want %q", l, got, want)
		}
	}
}

func frame(typ, flags uint8, stream uint32, payload ...byte) signal.H2Frame {
	return signal.H2Frame{Type: typ, Flags: flags, StreamID: stream, Payload: payload}
}

func TestAkamaiSynthetic(t *testing.T) {
	// Old Firefox: PRIORITY frames, wire weight 200 -> 201.
	frames := []signal.H2Frame{
		frame(4, 0, 0, 0, 1, 0, 1, 0, 0, 0, 4, 0, 2, 0, 0),
		frame(8, 0, 0, 0, 0xbf, 0, 1),
		frame(2, 0, 3, 0, 0, 0, 0, 200),
		frame(2, 0, 9, 0x80, 0, 0, 7, 0),
		frame(1, 5, 11), // HEADERS ends processing
		frame(8, 0, 0, 0, 0, 0, 5),
	}
	got, err := Akamai(frames, []string{":method", ":path", ":authority", ":scheme", "x-other"})
	if err != nil {
		t.Fatal(err)
	}
	if want := "1:65536;4:131072|12517377|3:0:0:201,9:1:7:1|m,p,a,s"; got != want {
		t.Errorf("got %q want %q", got, want)
	}

	// No WINDOW_UPDATE -> "00"; ACK settings ignored.
	got, err = Akamai([]signal.H2Frame{frame(4, 1, 0), frame(4, 0, 0, 0, 3, 0, 0, 0, 100)}, []string{":method"})
	if err != nil || got != "3:100|00|0|m" {
		t.Errorf("got %q err %v", got, err)
	}
}

func TestAkamaiErrors(t *testing.T) {
	if _, err := Akamai(nil, []string{":method"}); err != ErrNoSettings {
		t.Errorf("want ErrNoSettings, got %v", err)
	}
	s := frame(4, 0, 0)
	if _, err := Akamai([]signal.H2Frame{s}, nil); err != ErrNoPseudoHdrs {
		t.Errorf("want ErrNoPseudoHdrs, got %v", err)
	}
	if _, err := Akamai([]signal.H2Frame{frame(4, 0, 0, 1, 2, 3)}, []string{":method"}); err != ErrMalformed {
		t.Errorf("want ErrMalformed, got %v", err)
	}
	if _, err := Akamai([]signal.H2Frame{s, frame(8, 0, 0, 1)}, []string{":method"}); err != ErrMalformed {
		t.Errorf("want ErrMalformed, got %v", err)
	}
}

func TestHeaderOrder(t *testing.T) {
	hs := []signal.Header{{Name: ":method"}, {Name: "Host"}, {Name: "User-Agent"}, {Name: "X-AB-Test-IP"}, {Name: "accept"}, {Name: "Cookie"}, {Name: "cookie"}}
	got := HeaderOrder(hs)
	if want := "host,user-agent,accept,cookie,cookie"; got != want {
		t.Errorf("got %q want %q", got, want)
	}
	if h := Hash(got); len(h) != 12 || h != Hash(got) || strings.ToLower(h) != h {
		t.Errorf("bad hash %q", h)
	}
	if HeaderOrder(nil) != "" {
		t.Error("empty headers must give empty string")
	}
}
