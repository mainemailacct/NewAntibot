// Package stun is a minimal RFC 5389 Binding responder. It answers Binding
// Requests with an XOR-MAPPED-ADDRESS (the source address the packet arrived
// from) and silently ignores everything else, so a WebRTC srflx candidate
// reveals the address a browser uses for UDP (architecture 15.4).
package stun

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	magicCookie    = 0x2112A442
	headerLen      = 20
	typeBindingReq = 0x0001
	typeBindingOK  = 0x0101
	attrXORMapped  = 0x0020

	// MaxRequest is the largest datagram the responder inspects.
	MaxRequest = 548
)

// Results reported to Stats.Request.
const (
	ResultOK          = "ok"
	ResultIgnored     = "ignored"
	ResultRateLimited = "rate_limited"
)

// Handle answers one datagram. It appends the response to out[:0] and returns
// it, or returns nil when the packet is not a well-formed Binding Request
// (such packets are ignored, never answered). It never panics and does not
// allocate when out has capacity for 32 bytes.
func Handle(pkt []byte, src netip.AddrPort, out []byte) []byte {
	if len(pkt) < headerLen || len(pkt) > MaxRequest || len(pkt)%4 != 0 {
		return nil
	}
	if binary.BigEndian.Uint16(pkt[0:2]) != typeBindingReq {
		return nil
	}
	mlen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if mlen != len(pkt)-headerLen || binary.BigEndian.Uint32(pkt[4:8]) != magicCookie {
		return nil
	}
	// The attribute section must be well-formed TLVs padded to 4 bytes.
	for b := pkt[headerLen:]; len(b) > 0; {
		if len(b) < 4 {
			return nil
		}
		l := int(binary.BigEndian.Uint16(b[2:4]))
		l = (l + 3) &^ 3
		if 4+l > len(b) {
			return nil
		}
		b = b[4+l:]
	}
	addr := src.Addr().Unmap()
	if !addr.IsValid() {
		return nil
	}
	var fam byte = 0x01
	alen := 4
	if addr.Is6() {
		fam, alen = 0x02, 16
	}
	out = out[:0]
	out = binary.BigEndian.AppendUint16(out, typeBindingOK)
	out = binary.BigEndian.AppendUint16(out, uint16(4+4+alen))
	out = binary.BigEndian.AppendUint32(out, magicCookie)
	out = append(out, pkt[8:20]...) // transaction ID
	out = binary.BigEndian.AppendUint16(out, attrXORMapped)
	out = binary.BigEndian.AppendUint16(out, uint16(4+alen))
	out = append(out, 0, fam)
	out = binary.BigEndian.AppendUint16(out, src.Port()^uint16(magicCookie>>16))
	if alen == 4 {
		a := addr.As4()
		var m [4]byte
		binary.BigEndian.PutUint32(m[:], magicCookie)
		for i := range a {
			out = append(out, a[i]^m[i])
		}
	} else {
		a := addr.As16()
		var m [16]byte
		binary.BigEndian.PutUint32(m[:4], magicCookie)
		copy(m[4:], pkt[8:20])
		for i := range a {
			out = append(out, a[i]^m[i])
		}
	}
	return out
}

// Stats receives one callback per datagram (result is one of the Result* values).
type Stats interface{ Request(result string) }

// Options tune the Server.
type Options struct {
	// Rate and Burst bound requests per source IP (defaults 10/s, burst 20).
	Rate  float64
	Burst int
	// MaxSources caps tracked source IPs (default 100 000); above it unknown sources are dropped.
	MaxSources int
	Stats      Stats
	Now        func() time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

// Server is a UDP STUN responder.
type Server struct {
	conn *net.UDPConn
	opt  Options

	mu      sync.Mutex
	buckets map[netip.Addr]*bucket
	sweep   time.Time
}

// Listen binds the UDP socket (addr like ":3478" or "127.0.0.1:0").
func Listen(addr string, opt Options) (*Server, error) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	c, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, err
	}
	if opt.Rate <= 0 {
		opt.Rate = 10
	}
	if opt.Burst <= 0 {
		opt.Burst = 20
	}
	if opt.MaxSources <= 0 {
		opt.MaxSources = 100_000
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	return &Server{conn: c, opt: opt, buckets: make(map[netip.Addr]*bucket)}, nil
}

// Addr is the bound local address.
func (s *Server) Addr() net.Addr { return s.conn.LocalAddr() }

// Close stops Serve.
func (s *Server) Close() error { return s.conn.Close() }

func (s *Server) stat(r string) {
	if s.opt.Stats != nil {
		s.opt.Stats.Request(r)
	}
}

// allow applies the per-source token bucket.
func (s *Server) allow(a netip.Addr) bool {
	now := s.opt.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if now.Sub(s.sweep) > 30*time.Second {
		s.sweep = now
		for k, b := range s.buckets {
			if now.Sub(b.last) > 30*time.Second {
				delete(s.buckets, k)
			}
		}
	}
	b := s.buckets[a]
	if b == nil {
		if len(s.buckets) >= s.opt.MaxSources {
			return false
		}
		b = &bucket{tokens: float64(s.opt.Burst), last: now}
		s.buckets[a] = b
	}
	b.tokens = min(float64(s.opt.Burst), b.tokens+now.Sub(b.last).Seconds()*s.opt.Rate)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// Serve answers datagrams until ctx is done or the socket is closed.
func (s *Server) Serve(ctx context.Context) error {
	go func() { <-ctx.Done(); _ = s.conn.Close() }()
	in := make([]byte, MaxRequest+1)
	out := make([]byte, 0, 64)
	for {
		n, src, err := s.conn.ReadFromUDPAddrPort(in)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		resp := Handle(in[:n], src, out)
		if resp == nil {
			s.stat(ResultIgnored)
			continue
		}
		if !s.allow(src.Addr().Unmap()) {
			s.stat(ResultRateLimited)
			continue
		}
		_, _ = s.conn.WriteToUDPAddrPort(resp, src)
		s.stat(ResultOK)
	}
}
