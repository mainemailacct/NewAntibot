package tcpfp

import (
	"errors"
	"net/netip"
	"testing"
)

func TestParseCapturedV4(t *testing.T) {
	s, err := ParseSYN(loadHex(t, "linux-docker-v4.hex"))
	if err != nil {
		t.Fatal(err)
	}
	if s.Version != 4 || s.TTL != 64 || !s.DF || s.IPID != 0xb08d || s.Window != 64240 ||
		!s.HasMSS || s.MSS != 1460 || s.WScale != 10 || !s.SACKPerm || !s.HasTS || s.TSVal != 0x8ae3bb5a ||
		s.Layout != "mss,sok,ts,nop,ws" || s.OptLen != 20 || s.SrcPort != 0xd52e || s.DstPort != 8080 {
		t.Fatalf("unexpected parse: %+v", s)
	}
	if s.Src != netip.MustParseAddr("172.29.60.3") {
		t.Fatalf("src %v", s.Src)
	}
	if got, want := Signature(s), "4:64+0:20:1460:mss*44,10:mss,sok,ts,nop,ws:df,id+"; got != want {
		t.Fatalf("signature %q want %q", got, want)
	}
	g := GuessOS(s)
	if g.Family != FamilyLinux || g.Confidence < 0.9 || g.InitialTTL != 64 || g.Hops != 0 || !g.TTLConsistent {
		t.Fatalf("guess %+v", g)
	}
}

func TestParseCapturedV6(t *testing.T) {
	s, err := ParseSYN(loadHex(t, "linux-docker-v6.hex"))
	if err != nil {
		t.Fatal(err)
	}
	if s.Version != 6 || s.TTL != 64 || s.MSS != 1440 || s.Window != 64800 || s.Layout != "mss,sok,ts,nop,ws" || s.DstPort != 8080 {
		t.Fatalf("unexpected parse: %+v", s)
	}
	if got, want := Signature(s), "6:64+0:20:1440:mss*45,10:mss,sok,ts,nop,ws:flow"; got != want {
		t.Fatalf("signature %q want %q", got, want)
	}
	if g := GuessOS(s); g.Family != FamilyLinux {
		t.Fatalf("guess %+v", g)
	}
}

func TestStackFixtures(t *testing.T) {
	for _, f := range stackFixtures {
		t.Run(f.name, func(t *testing.T) {
			s, err := ParseSYN(BuildSYN(f.spec))
			if err != nil {
				t.Fatal(err)
			}
			g := GuessOS(s)
			if g.Family != f.family {
				t.Fatalf("family %s want %s (sig %s, %+v)", g.Family, f.family, Signature(s), g)
			}
			if g.Confidence < 0.6 {
				t.Fatalf("low confidence %+v", g)
			}
			if f.family != FamilyScanner && !g.TTLConsistent {
				t.Fatalf("ttl inconsistent %+v", g)
			}
		})
	}
}

func TestInitialTTL(t *testing.T) {
	cases := []struct {
		ttl        uint8
		ittl, hops int
	}{{64, 64, 0}, {55, 64, 9}, {128, 128, 0}, {117, 128, 11}, {250, 255, 5}, {255, 255, 0}, {30, 32, 2}, {65, 128, 63}}
	for _, c := range cases {
		i, h := InitialTTL(c.ttl)
		if i != c.ittl || h != c.hops {
			t.Errorf("ttl %d -> %d+%d want %d+%d", c.ttl, i, h, c.ittl, c.hops)
		}
	}
}

func TestTTLInconsistent(t *testing.T) {
	// Windows option layout but a Linux-looking TTL.
	s, _ := ParseSYN(BuildSYN(SYNSpec{TTL: 60, DF: true, Window: 64240, MSS: 1460, WScale: 8, Layout: "mss,nop,ws,nop,nop,sok"}))
	g := GuessOS(s)
	if g.Family != FamilyWindows || g.TTLConsistent {
		t.Fatalf("%+v", g)
	}
}

func TestQuirks(t *testing.T) {
	s, _ := ParseSYN(BuildSYN(SYNSpec{TTL: 64, Window: 29200, MSS: 1460, WScale: 7, TSVal: 0, Layout: "mss,sok,ts,nop,ws", ECN: true}))
	for _, q := range []string{QuirkTS0, QuirkSeq0, QuirkECN, QuirkIDZ} {
		if !s.HasQuirk(q) {
			t.Errorf("missing quirk %s in %v", q, s.Quirks)
		}
	}
	if s.HasQuirk(QuirkDF) {
		t.Error("unexpected df")
	}
}

func TestNonZeroPadding(t *testing.T) {
	raw := BuildSYN(SYNSpec{TTL: 64, Window: 1000, MSS: 1460, Layout: "mss,eol"})
	// BuildSYN pads: mss(4)+eol(1)+3 zero pad bytes; poison the padding.
	raw[len(raw)-1] = 0xff
	s, err := ParseSYN(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !s.HasQuirk(QuirkPad) || s.Layout != "mss,eol" {
		t.Fatalf("%v %q", s.Quirks, s.Layout)
	}
}

func TestUnknownOptionAndTruncated(t *testing.T) {
	raw := BuildSYN(SYNSpec{TTL: 64, Window: 1000, MSS: 1460, Layout: "mss"})
	raw = append(raw, 99, 4, 1, 2) // unknown option kind 99
	raw[20+12] = 7 << 4            // data offset 28 bytes
	s, err := ParseSYN(raw)
	if err != nil {
		t.Fatal(err)
	}
	if s.Layout != "mss,?99" || !s.HasQuirk(QuirkOptJunk) {
		t.Fatalf("%q %v", s.Layout, s.Quirks)
	}
	// Option length overruns the header.
	raw2 := BuildSYN(SYNSpec{TTL: 64, Window: 1000, Layout: "mss"})
	raw2[20+20+1] = 40
	s, err = ParseSYN(raw2)
	if err != nil || !s.HasQuirk(QuirkOptLen) {
		t.Fatalf("%v %v", err, s)
	}
}

func TestIPv6ExtensionHeaders(t *testing.T) {
	base := BuildSYN(SYNSpec{Src: netip.MustParseAddr("2001:db8::1"), Dst: netip.MustParseAddr("2001:db8::2"),
		TTL: 60, Window: 64800, MSS: 1440, WScale: 7, TSVal: 5, Layout: "mss,sok,ts,nop,ws"})
	// Insert hop-by-hop (8 bytes) + destination options (16 bytes).
	hbh := []byte{60, 0, 1, 4, 0, 0, 0, 0}
	dst := []byte{6, 1, 1, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	raw := append([]byte{}, base[:40]...)
	raw[6] = 0
	raw = append(raw, hbh...)
	raw = append(raw, dst...)
	raw = append(raw, base[40:]...)
	s, err := ParseSYN(raw)
	if err != nil {
		t.Fatal(err)
	}
	if s.IPLen != 64 || s.Layout != "mss,sok,ts,nop,ws" || s.TotLen != len(raw) {
		t.Fatalf("%+v", s)
	}
	// Fragment header with offset 0 is skipped; non-zero offset rejected.
	frag := []byte{6, 0, 0, 0, 0, 0, 0, 1}
	raw = append(append([]byte{}, base[:40]...), frag...)
	raw[6] = 44
	raw = append(raw, base[40:]...)
	if _, err := ParseSYN(raw); err != nil {
		t.Fatal(err)
	}
	raw[40+3] = 0x08
	if _, err := ParseSYN(raw); !errors.Is(err, ErrFragment) {
		t.Fatalf("got %v", err)
	}
}

func TestRejects(t *testing.T) {
	good := BuildSYN(SYNSpec{TTL: 64, Window: 100, MSS: 1460, Layout: "mss"})
	synack := append([]byte{}, good...)
	synack[20+13] = 0x12
	udp := append([]byte{}, good...)
	udp[9] = 17
	frag := append([]byte{}, good...)
	frag[6], frag[7] = 0x20, 0
	badIHL := append([]byte{}, good...)
	badIHL[0] = 0x43
	cases := map[string][]byte{
		"empty": nil, "synack": synack, "udp": udp, "frag": frag, "ihl": badIHL,
		"short": good[:25], "v5": {0x50, 0, 0}, "tcp-short": good[:30],
	}
	for n, c := range cases {
		if s, err := ParseSYN(c); err == nil {
			t.Errorf("%s: expected error, got %+v", n, s)
		}
	}
}

func TestEveryPrefixNoPanic(t *testing.T) {
	for _, f := range stackFixtures {
		raw := BuildSYN(f.spec)
		for i := 0; i <= len(raw); i++ {
			if s, err := ParseSYN(raw[:i]); err == nil {
				_ = GuessOS(s)
				_ = Signature(s)
			}
		}
	}
}

func FuzzParseSYN(f *testing.F) {
	for _, fx := range stackFixtures {
		f.Add(BuildSYN(fx.spec))
	}
	f.Add(loadHex(f, "linux-docker-v4.hex"))
	f.Add(loadHex(f, "linux-docker-v6.hex"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		s, err := ParseSYN(raw)
		if err != nil {
			if s != nil {
				t.Fatal("non-nil SYN with error")
			}
			return
		}
		if s.TotLen > len(raw) || s.TotLen < 40 {
			t.Fatalf("bad TotLen %d for %d bytes", s.TotLen, len(raw))
		}
		g := GuessOS(s)
		if g.Confidence < 0 || g.Confidence > 1 {
			t.Fatalf("confidence %v", g.Confidence)
		}
		_ = Signature(s)
	})
}

func BenchmarkParseSYN(b *testing.B) {
	raw := BuildSYN(stackFixtures[3].spec)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		s, _ := ParseSYN(raw)
		_ = GuessOS(s)
	}
}
