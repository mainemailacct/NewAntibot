package stun

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func bindingReq(txid [12]byte, attrs ...byte) []byte {
	b := make([]byte, 20, 20+len(attrs))
	binary.BigEndian.PutUint16(b[0:], typeBindingReq)
	binary.BigEndian.PutUint16(b[2:], uint16(len(attrs)))
	binary.BigEndian.PutUint32(b[4:], magicCookie)
	copy(b[8:], txid[:])
	return append(b, attrs...)
}

// decode parses a Binding success response and returns the XOR-MAPPED address.
func decode(t *testing.T, resp []byte) netip.AddrPort {
	t.Helper()
	if len(resp) < 24 || binary.BigEndian.Uint16(resp) != typeBindingOK {
		t.Fatalf("bad response %x", resp)
	}
	tx := resp[8:20]
	a := resp[20:]
	if binary.BigEndian.Uint16(a) != attrXORMapped {
		t.Fatalf("attr %x", a[:2])
	}
	l := int(binary.BigEndian.Uint16(a[2:]))
	v := a[4 : 4+l]
	port := binary.BigEndian.Uint16(v[2:]) ^ uint16(magicCookie>>16)
	var mask [16]byte
	binary.BigEndian.PutUint32(mask[:], magicCookie)
	copy(mask[4:], tx)
	switch v[1] {
	case 1:
		var ip [4]byte
		for i := range ip {
			ip[i] = v[4+i] ^ mask[i]
		}
		return netip.AddrPortFrom(netip.AddrFrom4(ip), port)
	case 2:
		var ip [16]byte
		for i := range ip {
			ip[i] = v[4+i] ^ mask[i]
		}
		return netip.AddrPortFrom(netip.AddrFrom16(ip), port)
	}
	t.Fatal("family")
	return netip.AddrPort{}
}

func TestHandleIPv4(t *testing.T) {
	src := netip.MustParseAddrPort("203.0.113.7:54321")
	resp := Handle(bindingReq([12]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}), src, nil)
	if got := decode(t, resp); got != src {
		t.Fatalf("got %v want %v", got, src)
	}
	if binary.BigEndian.Uint16(resp[2:]) != uint16(len(resp)-20) {
		t.Fatal("length field")
	}
}

func TestHandleIPv6AndMapped(t *testing.T) {
	src := netip.MustParseAddrPort("[2001:db8::1234]:4000")
	if got := decode(t, Handle(bindingReq([12]byte{9, 9, 9}), src, nil)); got != src {
		t.Fatalf("v6 got %v", got)
	}
	m := netip.MustParseAddrPort("[::ffff:198.51.100.9]:5000")
	if got := decode(t, Handle(bindingReq([12]byte{}), m, nil)); got.Addr() != netip.MustParseAddr("198.51.100.9") {
		t.Fatalf("mapped got %v", got)
	}
}

func TestHandleIgnores(t *testing.T) {
	src := netip.MustParseAddrPort("203.0.113.7:1")
	ok := bindingReq([12]byte{})
	bad := map[string][]byte{
		"empty":        nil,
		"short":        ok[:10],
		"not4":         append(append([]byte{}, ok...), 0),
		"badcookie":    func() []byte { b := append([]byte{}, ok...); b[4] = 0; return b }(),
		"wrongtype":    func() []byte { b := append([]byte{}, ok...); b[1] = 0x11; return b }(),
		"badlen":       func() []byte { b := append([]byte{}, ok...); b[3] = 4; return b }(),
		"truncatedTLV": bindingReq([12]byte{}, 0, 0x20, 0, 8, 1, 2, 3, 4),
		"dns":          append([]byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}, make([]byte, 8)...),
		"binding-resp": func() []byte { b := append([]byte{}, ok...); b[1] = 0x01; b[0] = 0x01; return b }(),
	}
	for name, p := range bad {
		if r := Handle(p, src, nil); r != nil {
			t.Errorf("%s: answered %x", name, r)
		}
	}
	// well-formed attributes (SOFTWARE, 3 bytes padded) are accepted
	if Handle(bindingReq([12]byte{}, 0x80, 0x22, 0, 3, 'a', 'b', 'c', 0), src, nil) == nil {
		t.Error("attrs with padding must be answered")
	}
	if Handle(make([]byte, MaxRequest+4), src, nil) != nil {
		t.Error("oversized must be ignored")
	}
}

func TestHandleNoAlloc(t *testing.T) {
	src := netip.MustParseAddrPort("203.0.113.7:54321")
	req := bindingReq([12]byte{})
	out := make([]byte, 0, 64)
	if n := testing.AllocsPerRun(100, func() { Handle(req, src, out) }); n != 0 {
		t.Fatalf("allocs %v", n)
	}
}

type statCount struct {
	mu sync.Mutex
	m  map[string]int
}

func (s *statCount) Request(r string) { s.mu.Lock(); s.m[r]++; s.mu.Unlock() }
func (s *statCount) get(r string) int { s.mu.Lock(); defer s.mu.Unlock(); return s.m[r] }

func TestServerUDPAndRateLimit(t *testing.T) {
	st := &statCount{m: map[string]int{}}
	now := time.Unix(1000, 0)
	var nm sync.Mutex
	srv, err := Listen("127.0.0.1:0", Options{Rate: 1, Burst: 3, Stats: st, Now: func() time.Time { nm.Lock(); defer nm.Unlock(); return now }})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = srv.Serve(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	c, err := net.DialUDP("udp", nil, srv.Addr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	local := c.LocalAddr().(*net.UDPAddr).AddrPort()
	buf := make([]byte, 128)
	got := 0
	for i := 0; i < 6; i++ {
		_, _ = c.Write(bindingReq([12]byte{byte(i)}))
		_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		n, err := c.Read(buf)
		if err != nil {
			continue
		}
		got++
		if a := decode(t, buf[:n]); a.Port() != local.Port() {
			t.Fatalf("mapped %v local %v", a, local)
		}
	}
	if got != 3 {
		t.Fatalf("answered %d, want burst 3", got)
	}
	if st.get(ResultOK) != 3 || st.get(ResultRateLimited) != 3 {
		t.Fatalf("stats ok=%d rl=%d", st.get(ResultOK), st.get(ResultRateLimited))
	}
	// junk is ignored and counted
	_, _ = c.Write([]byte("hello"))
	time.Sleep(100 * time.Millisecond)
	if st.get(ResultIgnored) != 1 {
		t.Fatalf("ignored=%d", st.get(ResultIgnored))
	}
	// tokens refill with time
	nm.Lock()
	now = now.Add(5 * time.Second)
	nm.Unlock()
	_, _ = c.Write(bindingReq([12]byte{99}))
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c.Read(buf); err != nil {
		t.Fatalf("after refill: %v", err)
	}
}

func FuzzHandle(f *testing.F) {
	f.Add(bindingReq([12]byte{1}), "203.0.113.7:1")
	f.Add(bindingReq([12]byte{2}, 0x80, 0x22, 0, 3, 'a', 'b', 'c', 0), "[2001:db8::1]:9")
	f.Add([]byte{}, "1.2.3.4:5")
	f.Add(make([]byte, 20), "[::ffff:1.2.3.4]:5")
	f.Fuzz(func(t *testing.T, pkt []byte, addr string) {
		ap, err := netip.ParseAddrPort(addr)
		if err != nil {
			return
		}
		r := Handle(pkt, ap, nil)
		if r == nil {
			return
		}
		if len(r) != 32 && len(r) != 44 {
			t.Fatalf("response length %d", len(r))
		}
		if got := decode(t, r); got.Addr() != ap.Addr().Unmap() || got.Port() != ap.Port() {
			t.Fatalf("mapped %v != %v", got, ap)
		}
	})
}
