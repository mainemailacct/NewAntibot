package syn

import (
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/bpf"

	"antibot/decision/fingerprint/tcpfp"
)

func testCapture(t *testing.T, cfg Config) *Capture {
	t.Helper()
	cfg.Enabled = true
	c := newCapture(cfg)
	c.live = true
	return c
}

func spec(f func(*tcpfp.SYNSpec)) []byte {
	s := tcpfp.SYNSpec{TTL: 64, DF: true, Window: 64240, MSS: 1460, WScale: 7, TSVal: 5, Layout: "mss,sok,ts,nop,ws", DstPort: 8443}
	if f != nil {
		f(&s)
	}
	return tcpfp.BuildSYN(s)
}

func TestFilter(t *testing.T) {
	vm, err := bpf.NewVM(BuildFilter(8443))
	if err != nil {
		t.Fatal(err)
	}
	v6 := func(s *tcpfp.SYNSpec) {
		s.Src, s.Dst = netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")
	}
	withACK := func(f func(*tcpfp.SYNSpec)) []byte {
		b := spec(f)
		ihl := int(b[0]&0xf) * 4
		if b[0]>>4 == 6 {
			ihl = 40
		}
		b[ihl+13] |= 0x10
		return b
	}
	udp := spec(nil)
	udp[9] = 17
	frag := spec(nil)
	frag[6] |= 0x20
	frag6 := spec(v6)
	frag6[6] = 44
	cases := []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"v4 syn", spec(nil), true},
		{"v6 syn", spec(v6), true},
		{"v4 syn+options-less", spec(func(s *tcpfp.SYNSpec) { s.Layout = "" }), true},
		{"v4 wrong port", spec(func(s *tcpfp.SYNSpec) { s.DstPort = 80 }), false},
		{"v6 wrong port", spec(func(s *tcpfp.SYNSpec) { v6(s); s.DstPort = 80 }), false},
		{"v4 synack", withACK(nil), false},
		{"v6 synack", withACK(v6), false},
		{"udp", udp, false},
		{"fragment", frag, false},
		{"v6 ext hdr", frag6, false},
		{"garbage", []byte{0x99, 1, 2, 3}, false},
	}
	for _, c := range cases {
		n, err := vm.Run(c.pkt)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if (n > 0) != c.want {
			t.Errorf("%s: accepted=%v want %v", c.name, n > 0, c.want)
		}
	}
	if _, err := bpf.Assemble(BuildFilter(8443)); err != nil {
		t.Fatal(err)
	}
}

func TestIngestAndLookup(t *testing.T) {
	c := testCapture(t, Config{Port: 8443, UntrustedCIDRs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}})
	now := time.Unix(1_000, 0)
	c.now = func() time.Time { return now }

	pkt := spec(func(s *tcpfp.SYNSpec) { s.Src = netip.MustParseAddr("203.0.113.9"); s.SrcPort = 5555 })
	c.ingest(append(pkt, []byte("payload")...)) // trailing payload is trimmed
	info, ok := c.Lookup(netip.MustParseAddrPort("203.0.113.9:5555"))
	if !ok || !info.Trusted {
		t.Fatalf("lookup: %v %+v", ok, info)
	}
	if len(info.RawSYN) != len(pkt) {
		t.Fatalf("raw len %d want %d", len(info.RawSYN), len(pkt))
	}
	if s, err := tcpfp.ParseSYN(info.RawSYN); err != nil || s.SrcPort != 5555 {
		t.Fatalf("%v %+v", err, s)
	}
	// IPv4-mapped IPv6 remote (dual-stack listener) resolves to the same key.
	if _, ok := c.Lookup(netip.MustParseAddrPort("[::ffff:203.0.113.9]:5555")); !ok {
		t.Fatal("mapped lookup failed")
	}
	if _, ok := c.Lookup(netip.MustParseAddrPort("203.0.113.9:5556")); ok {
		t.Fatal("wrong port matched")
	}
	// TTL expiry.
	now = now.Add(10*time.Second + time.Millisecond)
	if _, ok := c.Lookup(netip.MustParseAddrPort("203.0.113.9:5555")); ok {
		t.Fatal("expired entry returned")
	}
	// Untrusted CIDR.
	c.ingest(spec(func(s *tcpfp.SYNSpec) { s.Src = netip.MustParseAddr("10.1.2.3"); s.SrcPort = 1 }))
	info, ok = c.Lookup(netip.MustParseAddrPort("10.1.2.3:1"))
	if !ok || info.Trusted {
		t.Fatalf("untrusted: %v %+v", ok, info)
	}
	// Wrong port / garbage counted invalid.
	c.ingest(spec(func(s *tcpfp.SYNSpec) { s.DstPort = 22 }))
	c.ingest([]byte{1, 2, 3})
	if st := c.Stats(); st.Captured != 2 || st.Invalid != 2 {
		t.Fatalf("stats %+v", st)
	}
}

func TestIPv6Ingest(t *testing.T) {
	c := testCapture(t, Config{Port: 8443})
	a := netip.MustParseAddr("2001:db8::77")
	c.ingest(spec(func(s *tcpfp.SYNSpec) { s.Src, s.Dst, s.SrcPort = a, netip.MustParseAddr("2001:db8::1"), 4242 }))
	if _, ok := c.Lookup(netip.AddrPortFrom(a, 4242)); !ok {
		t.Fatal("v6 lookup failed")
	}
}

func TestBoundedMemory(t *testing.T) {
	c := testCapture(t, Config{Port: 8443, Capacity: 100})
	for i := 0; i < 1000; i++ {
		port := uint16(10000 + i)
		c.ingest(spec(func(s *tcpfp.SYNSpec) { s.SrcPort = port }))
	}
	if n := c.st.len(); n != 100 {
		t.Fatalf("stored %d, want 100", n)
	}
	if _, ok := c.Lookup(netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), 10000)); ok {
		t.Fatal("oldest entry should be evicted")
	}
	if _, ok := c.Lookup(netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), 10999)); !ok {
		t.Fatal("newest entry missing")
	}
	// Re-ingest of an existing key does not grow the store.
	c.ingest(spec(func(s *tcpfp.SYNSpec) { s.SrcPort = 10999 }))
	if c.st.len() != 100 {
		t.Fatal("grew on duplicate")
	}
}

func TestDisabledAndNil(t *testing.T) {
	c, err := New(Config{Enabled: false})
	if err != nil {
		t.Fatal(err)
	}
	if info, ok := c.Lookup(netip.MustParseAddrPort("1.2.3.4:5")); ok || info != nil {
		t.Fatal("disabled capture must miss")
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	var nc *Capture
	if _, ok := nc.Lookup(netip.MustParseAddrPort("1.2.3.4:5")); ok {
		t.Fatal("nil capture must miss")
	}
	var _ SYNSource = c
}

func TestConfigFromEnv(t *testing.T) {
	env := map[string]string{
		"AB_TCP_FP_ENABLED": "1", "AB_TCP_FP_IFACE": "eth0", "AB_TCP_FP_PORT": "9443",
		"AB_TCP_FP_UNTRUSTED_CIDRS": "10.0.0.0/8, 192.168.1.5/24",
	}
	c, err := ConfigFromEnv(func(k string) string { return env[k] })
	if err != nil || !c.Enabled || c.Interface != "eth0" || c.Port != 9443 || len(c.UntrustedCIDRs) != 2 ||
		c.UntrustedCIDRs[1].String() != "192.168.1.0/24" {
		t.Fatalf("%v %+v", err, c)
	}
	for _, bad := range []map[string]string{{"AB_TCP_FP_PORT": "x"}, {"AB_TCP_FP_PORT": "0"}, {"AB_TCP_FP_UNTRUSTED_CIDRS": "nope"}} {
		if _, err := ConfigFromEnv(func(k string) string { return bad[k] }); err == nil {
			t.Errorf("expected error for %v", bad)
		}
	}
	c, _ = ConfigFromEnv(func(string) string { return "" })
	if c.Enabled {
		t.Fatal("default must be disabled")
	}
}
