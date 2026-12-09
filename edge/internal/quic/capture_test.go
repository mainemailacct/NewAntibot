package quic

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

var testAddr = netip.MustParseAddrPort("192.0.2.7:4433")

// goClientHello returns the ClientHello handshake message Go's crypto/tls
// produces for a QUIC client (with a quic_transport_parameters extension).
func goClientHello(t testing.TB) []byte {
	t.Helper()
	conn := tls.QUICClient(&tls.QUICConfig{TLSConfig: &tls.Config{
		ServerName: "example.test", NextProtos: []string{"h3"}, MinVersion: tls.VersionTLS13,
	}})
	conn.SetTransportParameters([]byte{0x01, 0x04, 0x80, 0x00, 0x75, 0x30, 0x03, 0x02, 0x45, 0xc0, 0x04, 0x04, 0x80, 0xf0, 0x00, 0x00, 0x0e, 0x01, 0x04, 0x3f, 0x00})
	if err := conn.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for {
		ev := conn.NextEvent()
		if ev.Kind == tls.QUICWriteData && ev.Level == tls.QUICEncryptionLevelInitial {
			return ev.Data
		}
		if ev.Kind == tls.QUICNoEvent {
			t.Fatal("no ClientHello produced")
		}
	}
}

func TestStoreReassemblesAcrossPackets(t *testing.T) {
	hello := goClientHello(t)
	if len(hello) < 100 {
		t.Fatalf("hello too short: %d", len(hello))
	}
	dcid := mustHex("a1a2a3a4a5a6a7a8")
	cut := len(hello) / 2
	p1 := encryptInitial(t, Version1, dcid, 0, cryptoFrame(0, hello[:cut]))
	p2 := encryptInitial(t, Version1, dcid, 1, cryptoFrame(uint64(cut), hello[cut:]))

	// In order, and reversed: both must reassemble.
	for name, order := range map[string][][]byte{"in-order": {p1, p2}, "reversed": {p2, p1}} {
		t.Run(name, func(t *testing.T) {
			s := NewStore(16, time.Minute)
			s.Observe(order[0], testAddr)
			if s.Lookup(net.UDPAddrFromAddrPort(testAddr)) != nil {
				t.Fatal("capture before the hello is complete")
			}
			s.Observe(order[1], testAddr)
			res := s.Lookup(net.UDPAddrFromAddrPort(testAddr))
			if res == nil {
				t.Fatal("no capture")
			}
			ja4q, qtp := Fingerprints(hello)
			if res.JA4Q != ja4q || res.QTP != qtp || !bytes.Equal(res.ClientHello, hello) || res.ServerName != "example.test" {
				t.Fatalf("result %+v", res)
			}
			if !strings.HasPrefix(res.JA4Q, "q13d") || !strings.Contains(res.JA4Q, "h3") {
				t.Errorf("ja4q = %q", res.JA4Q)
			}
			if !strings.Contains(res.QTP, "_30000_1472_") || !strings.HasSuffix(res.QTP, "_n") {
				t.Errorf("qtp = %q", res.QTP)
			}
			// IPv4-mapped peers resolve to the same entry.
			mapped := &net.UDPAddr{IP: net.ParseIP("::ffff:192.0.2.7"), Port: 4433}
			if s.Lookup(mapped) == nil {
				t.Error("mapped address not found")
			}
			if st := s.Stats(); st.Captured != 1 {
				t.Errorf("stats %+v", st)
			}
		})
	}
}

func TestStoreLimits(t *testing.T) {
	s := NewStore(16, time.Minute)
	// A hello that never completes: three packets, then the entry is closed and a fourth is not decrypted.
	dcid := mustHex("b1b2b3b4")
	hello := goClientHello(t)
	for i := 0; i < 5; i++ {
		s.Observe(encryptInitial(t, Version1, dcid, uint32(i), cryptoFrame(uint64(10*(i+1)), hello[10:20])), testAddr)
	}
	if got := s.Stats(); got.Failed != 1 || got.Captured != 0 {
		t.Fatalf("stats %+v", got)
	}
	// Declared length beyond 4 KB: give up immediately.
	s2 := NewStore(16, time.Minute)
	big := append([]byte{0x01, 0x00, 0x20, 0x00}, make([]byte, 100)...)
	s2.Observe(encryptInitial(t, Version1, mustHex("c1c2c3c4"), 0, cryptoFrame(0, big)), testAddr)
	if got := s2.Stats(); got.Failed != 1 {
		t.Fatalf("oversized hello stats %+v", got)
	}
	// Not a ClientHello.
	s3 := NewStore(16, time.Minute)
	s3.Observe(encryptInitial(t, Version1, mustHex("d1d2d3d4"), 0, cryptoFrame(0, []byte{0x02, 0, 0, 1, 0})), testAddr)
	if got := s3.Stats(); got.Failed != 1 {
		t.Fatalf("non-hello stats %+v", got)
	}
}

func TestStoreBoundedAndExpiring(t *testing.T) {
	hello := goClientHello(t)
	now := time.Unix(1000, 0)
	s := NewStore(4, 30*time.Second)
	s.now = func() time.Time { return now }
	for i := 0; i < 20; i++ {
		dcid := []byte{0xe0, byte(i), 3, 4, 5, 6, 7, 8}
		from := netip.AddrPortFrom(netip.MustParseAddr("192.0.2.9"), uint16(2000+i))
		s.Observe(encryptInitial(t, Version1, dcid, 0, cryptoFrame(0, hello)), from)
	}
	if s.Len() != 4 {
		t.Fatalf("len = %d, want 4 (LRU bound)", s.Len())
	}
	if len(s.byAddr) != 4 {
		t.Fatalf("addr index = %d, want 4", len(s.byAddr))
	}
	last := net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("192.0.2.9"), 2019))
	if s.Lookup(last) == nil {
		t.Fatal("newest capture missing")
	}
	if s.Lookup(net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("192.0.2.9"), 2000))) != nil {
		t.Fatal("evicted capture still visible")
	}
	now = now.Add(31 * time.Second)
	if s.Lookup(last) != nil {
		t.Fatal("capture visible after TTL")
	}
}

func TestStoreIgnoresNonInitials(t *testing.T) {
	s := NewStore(4, 0)
	s.Observe(make([]byte, 1300), testAddr)
	s.Observe([]byte{0x40, 1, 2, 3}, testAddr)
	if s.Len() != 0 {
		t.Fatal("tracked a non-initial")
	}
}

// TestPacketConnObserves checks the wrapper over a real loopback UDP socket:
// data reaches the reader unchanged and the capture is recorded.
func TestPacketConnObserves(t *testing.T) {
	hello := goClientHello(t)
	srv, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	store := NewStore(16, 0)
	pc := WrapPacketConn(srv, store)
	cli, err := net.Dial("udp", srv.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	pkt := encryptInitial(t, Version1, mustHex("f1f2f3f4f5f6f7f8"), 0, cryptoFrame(0, hello))
	if _, err := cli.Write(pkt); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2000)
	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, from, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf[:n], pkt) {
		t.Fatal("datagram altered by the wrapper")
	}
	if store.Lookup(from) == nil {
		t.Fatal("no capture for the sender")
	}
}

func BenchmarkObserveInitial(b *testing.B) {
	hello := goClientHello(b)
	pkt := encryptInitial(b, Version1, mustHex("0102030405060708"), 0, cryptoFrame(0, hello))
	s := NewStore(1024, 0)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.Observe(pkt, testAddr)
		// Make every iteration a fresh connection so the full path (decrypt, reassemble, fingerprint) is measured.
		s.byDCID.Purge()
		clear(s.byAddr)
	}
}

func BenchmarkParseInitial(b *testing.B) {
	pkt := readHex(b, "rfc9001_a2_client_initial.hex")
	buf := make([]byte, len(pkt))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := ParseInitial(pkt, buf); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkIgnoreNonInitial(b *testing.B) {
	dg := make([]byte, 1252)
	dg[0] = 0x40
	s := NewStore(16, 0)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		s.Observe(dg, testAddr)
	}
}

func TestStoreBudgetPerSource(t *testing.T) {
	hello := goClientHello(t)
	now := time.Unix(1000, 0)
	s := NewStore(1024, time.Minute)
	s.now = func() time.Time { return now }
	send := func(i int, src string) {
		dcid := []byte{0xf0, byte(i), byte(i >> 8), 4, 5, 6, 7, 8}
		s.Observe(encryptInitial(t, Version1, dcid, 0, cryptoFrame(0, hello)), netip.AddrPortFrom(netip.MustParseAddr(src), uint16(3000+i)))
	}
	n := int(DefaultSourceBurst) + 15
	for i := 0; i < n; i++ {
		send(i, "192.0.2.50")
	}
	st := s.Stats()
	if st.Captured != uint64(DefaultSourceBurst) || st.Limited != 15 {
		t.Fatalf("flood stats %+v", st)
	}
	// Another source is unaffected, and so is the flooder after the bucket refills.
	send(1000, "192.0.2.51")
	if st = s.Stats(); st.Captured != uint64(DefaultSourceBurst)+1 {
		t.Fatalf("other source blocked: %+v", st)
	}
	now = now.Add(time.Second)
	send(2000, "192.0.2.50")
	if st = s.Stats(); st.Captured != uint64(DefaultSourceBurst)+2 {
		t.Fatalf("no refill: %+v", st)
	}
	// An in-progress connection is never charged again.
	s2 := NewStore(16, time.Minute)
	s2.now = func() time.Time { return now }
	dcid := mustHex("a1a2a3a4a5a6a7a8")
	cut := len(hello) / 2
	s2.budget.global = bucket{tokens: 1, last: now}
	s2.budget.glbRate = 0
	s2.Observe(encryptInitial(t, Version1, dcid, 0, cryptoFrame(0, hello[:cut])), testAddr)
	s2.Observe(encryptInitial(t, Version1, dcid, 1, cryptoFrame(uint64(cut), hello[cut:])), testAddr)
	if st = s2.Stats(); st.Captured != 1 || st.Limited != 0 {
		t.Fatalf("second packet of a tracked connection was limited: %+v", st)
	}
}

func TestStoreBudgetGlobalAndIPv6(t *testing.T) {
	hello := goClientHello(t)
	now := time.Unix(1000, 0)
	s := NewStore(64, time.Minute)
	s.now = func() time.Time { return now }
	s.budget.global = bucket{tokens: 3, last: now}
	s.budget.glbRate = 0
	for i := 0; i < 6; i++ {
		src := netip.MustParseAddr("192.0.2." + string(rune('1'+i)))
		dcid := []byte{0xf1, byte(i), 3, 4, 5, 6, 7, 8}
		s.Observe(encryptInitial(t, Version1, dcid, 0, cryptoFrame(0, hello)), netip.AddrPortFrom(src, 4000))
	}
	if st := s.Stats(); st.Captured != 3 || st.Limited != 3 {
		t.Fatalf("global budget: %+v", st)
	}
	if sourceKey(netip.MustParseAddr("2001:db8::1")) != sourceKey(netip.MustParseAddr("2001:db8::ffff:2")) {
		t.Fatal("IPv6 sources in one /64 must share a bucket")
	}
	if sourceKey(netip.MustParseAddr("::ffff:192.0.2.1")) != netip.MustParseAddr("192.0.2.1") {
		t.Fatal("mapped IPv4 not unmapped")
	}
}
