package l1tcp

import (
	"context"
	"sort"
	"testing"

	"antibot/decision/fingerprint/tcpfp"
	"antibot/decision/signal"
)

var (
	winSpec   = tcpfp.SYNSpec{TTL: 117, DF: true, IPID: 100, Seq: 1, Window: 64240, MSS: 1460, WScale: 8, Layout: "mss,nop,ws,nop,nop,sok"}
	linuxSpec = tcpfp.SYNSpec{TTL: 55, DF: true, Seq: 3, Window: 64240, MSS: 1460, WScale: 7, TSVal: 1234567, Layout: "mss,sok,ts,nop,ws"}
	macSpec   = tcpfp.SYNSpec{TTL: 52, DF: true, IPID: 0x4242, Seq: 5, Window: 65535, MSS: 1460, WScale: 6, TSVal: 777, Layout: "mss,nop,ws,nop,nop,ts,sok,eol"}
)

func with(s tcpfp.SYNSpec, f func(*tcpfp.SYNSpec)) tcpfp.SYNSpec { f(&s); return s }

func rc(os string, spec *tcpfp.SYNSpec, trusted bool) *signal.RequestContext {
	r := &signal.RequestContext{}
	r.Enrich.Device.OS = os
	if spec != nil {
		r.TCP = &signal.TCPInfo{RawSYN: tcpfp.BuildSYN(*spec), Trusted: trusted}
	}
	return r
}

func ids(sigs []signal.Signal) []string {
	var out []string
	for _, s := range sigs {
		out = append(out, s.ID)
	}
	sort.Strings(out)
	return out
}

func TestCollect(t *testing.T) {
	scanner := tcpfp.SYNSpec{TTL: 255, IPID: 9, Seq: 7, Window: 1024, MSS: 1460, Layout: "mss"}
	cases := []struct {
		name string
		rc   *signal.RequestContext
		want []string
	}{
		{"nil TCP", rc("windows", nil, true), nil},
		{"untrusted ignored", rc("windows", &linuxSpec, false), nil},
		{"windows ua + windows stack", rc("windows", &winSpec, true), nil},
		{"windows ua + linux stack", rc("windows", &linuxSpec, true), []string{IDOSMismatch}},
		{"macos ua + linux stack", rc("macos", &linuxSpec, true), []string{IDOSMismatch}},
		{"ios ua + darwin stack", rc("ios", &macSpec, true), nil},
		{"macos ua + darwin stack", rc("macos", &macSpec, true), nil},
		{"android ua + linux stack", rc("android", &linuxSpec, true), nil},
		{"chromeos ua + linux stack", rc("chromeos", &linuxSpec, true), nil},
		{"android ua + windows stack", rc("android", &winSpec, true), []string{IDOSMismatch}},
		{"unknown ua os", rc("other", &linuxSpec, true), nil},
		{"empty ua os", rc("", &winSpec, true), nil},
		{"scanner", rc("windows", &scanner, true), []string{IDUncommonStack}},
		{"no options", rc("", ptr(tcpfp.SYNSpec{TTL: 60, Window: 5000}), true), []string{IDUncommonStack}},
		{"tiny window", rc("linux", ptr(with(linuxSpec, func(s *tcpfp.SYNSpec) { s.Window = 512 })), true), []string{IDUncommonStack}},
		{"ethernet mss", rc("windows", &winSpec, true), nil},
		{"pppoe mss 1452", rc("windows", ptr(with(winSpec, func(s *tcpfp.SYNSpec) { s.MSS = 1452 })), true), nil},
		{"pppoe v6 mss 1432", rc("windows", ptr(with(winSpec, func(s *tcpfp.SYNSpec) { s.MSS = 1432 })), true), nil},
		{"mobile mss 1400", rc("android", ptr(with(linuxSpec, func(s *tcpfp.SYNSpec) { s.MSS = 1400 })), true), nil},
		{"mobile mss 1380", rc("android", ptr(with(linuxSpec, func(s *tcpfp.SYNSpec) { s.MSS = 1380 })), true), nil},
		{"mobile mss 1360", rc("android", ptr(with(linuxSpec, func(s *tcpfp.SYNSpec) { s.MSS = 1360 })), true), nil},
		{"mobile mss 1358", rc("ios", ptr(with(macSpec, func(s *tcpfp.SYNSpec) { s.MSS = 1358 })), true), nil},
		{"vpn mss 1300", rc("windows", ptr(with(winSpec, func(s *tcpfp.SYNSpec) { s.MSS = 1300 })), true), []string{IDTunnelMSS}},
		{"warp mss 1240", rc("macos", ptr(with(macSpec, func(s *tcpfp.SYNSpec) { s.MSS = 1240 })), true), []string{IDTunnelMSS}},
		{"ttl inconsistent", rc("windows", ptr(with(winSpec, func(s *tcpfp.SYNSpec) { s.TTL = 60 })), true), []string{IDTTLAnomaly}},
		{"too many hops", rc("windows", ptr(with(winSpec, func(s *tcpfp.SYNSpec) { s.TTL = 80 })), true), []string{IDTTLAnomaly}},
		{"normal hops", rc("windows", ptr(with(winSpec, func(s *tcpfp.SYNSpec) { s.TTL = 100 })), true), nil},
		{"garbage syn", &signal.RequestContext{TCP: &signal.TCPInfo{RawSYN: []byte{1, 2, 3}, Trusted: true}}, nil},
	}
	c := New()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := c.Collect(context.Background(), tc.rc)
			if err != nil {
				t.Fatal(err)
			}
			g := ids(got)
			if len(g) != len(tc.want) {
				t.Fatalf("got %v want %v (%+v)", g, tc.want, got)
			}
			for i := range g {
				if g[i] != tc.want[i] {
					t.Fatalf("got %v want %v", g, tc.want)
				}
			}
			for _, s := range got {
				if s.Score < 0 || s.Score > 1 || s.Confidence <= 0 || s.Confidence > 1 {
					t.Errorf("out of range: %+v", s)
				}
			}
		})
	}
}

func ptr(s tcpfp.SYNSpec) *tcpfp.SYNSpec { return &s }

func TestMismatchConfidence(t *testing.T) {
	got, _ := New().Collect(context.Background(), rc("windows", &linuxSpec, true))
	if len(got) != 1 || got[0].Score != 1 || got[0].Confidence < 0.7 || got[0].Confidence > 0.9 {
		t.Fatalf("%+v", got)
	}
	if got[0].Category != signal.CatUnknownBot {
		t.Fatalf("category %s", got[0].Category)
	}
}

func TestDefs(t *testing.T) {
	c := New()
	want := map[string]float64{IDOSMismatch: 2.0, IDUncommonStack: 2.5, IDTunnelMSS: 0.8, IDTTLAnomaly: 0.6}
	reg := signal.NewRegistry()
	if err := reg.Register(c.Defs()...); err != nil {
		t.Fatal(err)
	}
	for id, w := range want {
		d, ok := reg.Lookup(id)
		if !ok || d.DefaultWeight != w || d.Layer != signal.LayerNetwork {
			t.Errorf("%s: %+v", id, d)
		}
	}
	if c.Layer() != signal.LayerNetwork || c.Name() == "" {
		t.Fatal("name/layer")
	}
}

func TestCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := New().Collect(ctx, rc("windows", &linuxSpec, true)); err == nil {
		t.Fatal("expected ctx error")
	}
}

func FuzzCollect(f *testing.F) {
	f.Add(tcpfp.BuildSYN(winSpec), "windows")
	f.Add(tcpfp.BuildSYN(linuxSpec), "ios")
	f.Fuzz(func(t *testing.T, raw []byte, os string) {
		r := &signal.RequestContext{TCP: &signal.TCPInfo{RawSYN: raw, Trusted: true}}
		r.Enrich.Device.OS = os
		if _, err := New().Collect(context.Background(), r); err != nil {
			t.Fatal(err)
		}
	})
}
