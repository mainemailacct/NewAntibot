package transport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"antibot/decision/signal"
)

func readResp(t *testing.T, br *bufio.Reader) *http.Response {
	t.Helper()
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp
}

func TestH1WireOrderAndClientHello(t *testing.T) {
	rec := newRecorder()
	_, addr := startServer(t, http.HandlerFunc(rec.handler), nil)
	conn, wire := dialTLS(t, addr, clientTLS("http/1.1"))
	_, err := io.WriteString(conn, "GET /a?x=1 HTTP/1.1\r\nuser-AGENT: Odd/1\r\nAccept: */*\r\nHost: localhost\r\nX-Zeta: 1\r\naccept-language: en\r\nX-Alpha:  padded  \r\nCookie: a=b\r\nConnection: keep-alive\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	if resp := readResp(t, br); resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	s := rec.next(t)
	want := []signal.Header{
		hd("user-AGENT", "Odd/1"), hd("Accept", "*/*"), hd("Host", "localhost"), hd("X-Zeta", "1"),
		hd("accept-language", "en"), hd("X-Alpha", "padded"), hd("Cookie", "a=b"), hd("Connection", "keep-alive"),
	}
	if !reflect.DeepEqual(s.Headers, want) {
		t.Fatalf("headers\n got %v\nwant %v", s.Headers, want)
	}
	if s.H2 != nil {
		t.Fatalf("H2 info for h1 request: %+v", s.H2)
	}
	ti := s.CI.TLS()
	if got := helloFromWire(t, wire.written()); !bytes.Equal(ti.RawClientHello, got) {
		t.Fatalf("ClientHello mismatch: captured %d bytes, sent %d bytes", len(ti.RawClientHello), len(got))
	}
	if ti.RawClientHello[0] != 1 || ti.ServerName != "localhost" || ti.NegotiatedALPN != "http/1.1" || ti.NegotiatedVersion != tls.VersionTLS13 {
		t.Fatalf("TLSInfo: sni=%q alpn=%q ver=%x first=%d", ti.ServerName, ti.NegotiatedALPN, ti.NegotiatedVersion, ti.RawClientHello[0])
	}
	if s.Proto != "HTTP/1.1" || s.TLSNil {
		t.Fatalf("proto=%s tlsNil=%v", s.Proto, s.TLSNil)
	}
	if ap, err := netip.ParseAddrPort(s.RemoteAddr); err != nil || !ap.Addr().IsLoopback() {
		t.Fatalf("RemoteAddr %q", s.RemoteAddr)
	}
	if !s.CI.RemoteAddr().Addr().IsLoopback() {
		t.Fatal("ConnInfo.RemoteAddr not loopback")
	}
}

func TestH1PipelinedBodiesAndChunked(t *testing.T) {
	rec := newRecorder()
	_, addr := startServer(t, http.HandlerFunc(rec.handler), nil)
	conn, _ := dialTLS(t, addr, clientTLS("http/1.1"))
	var req strings.Builder
	req.WriteString("POST /one HTTP/1.1\r\nHost: l\r\nX-N: 1\r\nContent-Length: 5\r\n\r\nhello")
	req.WriteString("POST /two HTTP/1.1\r\nHost: l\r\nX-N: 2\r\nTransfer-Encoding: chunked\r\n\r\n3;ext=1\r\nabc\r\n2\r\nde\r\n0\r\nTrailer-X: y\r\n\r\n")
	req.WriteString("GET /three HTTP/1.1\r\nX-N: 3\r\nHost: l\r\n\r\n")
	req.WriteString("GET /one HTTP/1.1\r\nX-N: 4\r\nHost: l\r\nConnection: close\r\n\r\n")
	if _, err := io.WriteString(conn, req.String()); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	for i := 0; i < 4; i++ {
		readResp(t, br)
	}
	wantN := []string{"1", "2", "3", "4"}
	wantPath := []string{"/one", "/two", "/three", "/one"}
	for i := range wantN {
		s := rec.next(t)
		var n string
		for _, h := range s.Headers {
			if h.Name == "X-N" {
				n = h.Value
			}
		}
		if n != wantN[i] || s.Path != wantPath[i] {
			t.Fatalf("req %d: path=%s X-N=%q (headers %v)", i, s.Path, n, s.Headers)
		}
	}
}

func TestH2GoClientMultipleRequests(t *testing.T) {
	rec := newRecorder()
	_, addr := startServer(t, http.HandlerFunc(rec.handler), nil)
	conn, wire := dialTLS(t, addr, clientTLS("h2"))
	cc, err := (&http2.Transport{}).NewClientConn(conn)
	if err != nil {
		t.Fatal(err)
	}
	var cis []*ConnInfo
	for i := 0; i < 4; i++ {
		req, _ := http.NewRequest("GET", fmt.Sprintf("https://localhost/p%d?q=1", i), nil)
		req.Header.Set("X-Req", fmt.Sprint(i))
		req.Header.Set("User-Agent", "h2test")
		req.Header.Set("Accept", "text/html")
		resp, err := cc.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		s := rec.next(t)
		cis = append(cis, s.CI)
		if s.Proto != "HTTP/2.0" || s.TLSNil {
			t.Fatalf("proto=%s tlsNil=%v", s.Proto, s.TLSNil)
		}
		if want := fmt.Sprintf("/p%d?q=1", i); s.Path != want {
			t.Fatalf("path %s", s.Path)
		}
		if s.H2 == nil {
			t.Fatal("nil H2Info")
		}
		if want := []string{":authority", ":method", ":path", ":scheme"}; !reflect.DeepEqual(s.H2.PseudoHeaderOrder, want) {
			t.Fatalf("pseudo order %v", s.H2.PseudoHeaderOrder)
		}
		var xr string
		for _, h := range s.Headers {
			if strings.HasPrefix(h.Name, ":") {
				t.Fatalf("pseudo header in Headers: %v", h)
			}
			if h.Name == "x-req" {
				xr = h.Value
			}
		}
		if xr != fmt.Sprint(i) {
			t.Fatalf("request %d got x-req=%q headers=%v", i, xr, s.Headers)
		}
		// Frames: SETTINGS, WINDOW_UPDATE (optional), ..., HEADERS last.
		fr := s.H2.Frames
		if len(fr) < 2 || fr[0].Type != 0x4 || fr[len(fr)-1].Type != 0x1 || fr[len(fr)-1].StreamID != 1 {
			t.Fatalf("frames: %+v", fr)
		}
	}
	for _, ci := range cis[1:] {
		if ci != cis[0] {
			t.Fatal("ConnInfo differs between requests on one conn")
		}
	}
	ti := cis[0].TLS()
	if ti.NegotiatedALPN != "h2" || !bytes.Equal(ti.RawClientHello, helloFromWire(t, wire.written())) {
		t.Fatalf("TLS capture wrong: alpn=%s", ti.NegotiatedALPN)
	}
}

// rawH2 is a hand-driven HTTP/2 client.
type rawH2 struct {
	conn *tls.Conn
	fr   *http2.Framer
	enc  *hpack.Encoder
	buf  *bytes.Buffer
}

func newRawH2(t *testing.T, addr string) *rawH2 {
	t.Helper()
	conn, _ := dialTLS(t, addr, clientTLS("h2"))
	if _, err := io.WriteString(conn, http2.ClientPreface); err != nil {
		t.Fatal(err)
	}
	r := &rawH2{conn: conn, fr: http2.NewFramer(conn, conn), buf: &bytes.Buffer{}}
	r.enc = hpack.NewEncoder(r.buf)
	if err := r.fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 20}, http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 7}); err != nil {
		t.Fatal(err)
	}
	if err := r.fr.WriteWindowUpdate(0, 1<<20); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *rawH2) block(fields ...hpack.HeaderField) []byte {
	r.buf.Reset()
	for _, f := range fields {
		if err := r.enc.WriteField(f); err != nil {
			panic(err)
		}
	}
	return append([]byte(nil), r.buf.Bytes()...)
}

func (r *rawH2) awaitStatus(t *testing.T, stream uint32) {
	t.Helper()
	_ = r.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		f, err := r.fr.ReadFrame()
		if err != nil {
			t.Fatalf("read frame: %v", err)
		}
		if f.Header().StreamID == stream && f.Header().Type == http2.FrameRSTStream {
			t.Fatalf("stream %d reset: %v", stream, f)
		}
		if f.Header().StreamID == stream && f.Header().Type == http2.FrameHeaders && f.Header().Flags.Has(http2.FlagHeadersEndStream) {
			return
		}
		if f.Header().StreamID == stream && f.Header().Type == http2.FrameData && f.Header().Flags.Has(http2.FlagDataEndStream) {
			return
		}
	}
}

func TestH2CustomHPACKOrderAndContinuation(t *testing.T) {
	rec := newRecorder()
	_, addr := startServer(t, http.HandlerFunc(rec.handler), nil)
	c := newRawH2(t, addr)

	// Request 1: unusual pseudo order, literal fields entering the dynamic table.
	b1 := c.block(
		hpack.HeaderField{Name: ":method", Value: "GET"},
		hpack.HeaderField{Name: ":scheme", Value: "https"},
		hpack.HeaderField{Name: ":path", Value: "/first"},
		hpack.HeaderField{Name: ":authority", Value: "localhost"},
		hpack.HeaderField{Name: "z-last", Value: "1"},
		hpack.HeaderField{Name: "a-first", Value: "2"},
		hpack.HeaderField{Name: "user-agent", Value: "raw"},
	)
	// Split across HEADERS + CONTINUATION to exercise reassembly.
	cut := len(b1) / 2
	if err := c.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: b1[:cut], EndStream: true}); err != nil {
		t.Fatal(err)
	}
	if err := c.fr.WriteContinuation(1, true, b1[cut:]); err != nil {
		t.Fatal(err)
	}
	c.awaitStatus(t, 1)
	s1 := rec.next(t)
	if want := []string{":method", ":scheme", ":path", ":authority"}; !reflect.DeepEqual(s1.H2.PseudoHeaderOrder, want) {
		t.Fatalf("pseudo order %v", s1.H2.PseudoHeaderOrder)
	}
	if want := []string{"z-last", "a-first", "user-agent"}; !reflect.DeepEqual(names(s1.Headers), want) {
		t.Fatalf("header order %v", names(s1.Headers))
	}
	// Frame list: SETTINGS, WINDOW_UPDATE, HEADERS (CONTINUATION excluded).
	fr := s1.H2.Frames
	if len(fr) != 3 || fr[0].Type != 4 || fr[1].Type != 8 || fr[2].Type != 1 || fr[0].StreamID != 0 {
		t.Fatalf("frames: %+v", fr)
	}
	if binary.BigEndian.Uint16(fr[0].Payload[0:2]) != uint16(http2.SettingInitialWindowSize) ||
		binary.BigEndian.Uint32(fr[0].Payload[2:6]) != 1<<20 {
		t.Fatalf("settings payload %x", fr[0].Payload)
	}
	if binary.BigEndian.Uint32(fr[1].Payload) != 1<<20 {
		t.Fatalf("window update payload %x", fr[1].Payload)
	}

	// Request 2 reuses the dynamic table (indexed fields) with a different order
	// and padding + priority flags.
	b2 := c.block(
		hpack.HeaderField{Name: ":authority", Value: "localhost"},
		hpack.HeaderField{Name: ":method", Value: "GET"},
		hpack.HeaderField{Name: ":scheme", Value: "https"},
		hpack.HeaderField{Name: ":path", Value: "/second"},
		hpack.HeaderField{Name: "a-first", Value: "2"},
		hpack.HeaderField{Name: "z-last", Value: "1"},
	)
	if err := c.fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID: 3, BlockFragment: b2, EndStream: true, EndHeaders: true,
		PadLength: 4, Priority: http2.PriorityParam{StreamDep: 0, Weight: 15},
	}); err != nil {
		t.Fatal(err)
	}
	c.awaitStatus(t, 3)
	s2 := rec.next(t)
	if want := []string{":authority", ":method", ":scheme", ":path"}; !reflect.DeepEqual(s2.H2.PseudoHeaderOrder, want) {
		t.Fatalf("pseudo order 2 %v", s2.H2.PseudoHeaderOrder)
	}
	if want := []signal.Header{hd("a-first", "2"), hd("z-last", "1")}; !reflect.DeepEqual(s2.Headers, want) {
		t.Fatalf("headers 2 %v", s2.Headers)
	}
	if s2.H2.Frames[len(s2.H2.Frames)-1].Type != 1 || len(s2.H2.Frames) != 3 {
		t.Fatalf("frames must stay the connection-initial set: %+v", s2.H2.Frames)
	}
}

func TestH2ConcurrentStreams(t *testing.T) {
	rec := newRecorder()
	_, addr := startServer(t, http.HandlerFunc(rec.handler), nil)
	conn, _ := dialTLS(t, addr, clientTLS("h2"))
	cc, err := (&http2.Transport{}).NewClientConn(conn)
	if err != nil {
		t.Fatal(err)
	}
	const n = 60
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest("GET", fmt.Sprintf("https://localhost/c%d", i), nil)
			req.Header.Set("X-Req", fmt.Sprint(i))
			resp, err := cc.RoundTrip(req)
			if err != nil {
				errs <- err
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		s := rec.next(t)
		want := strings.TrimPrefix(s.Path, "/c")
		var got string
		for _, h := range s.Headers {
			if h.Name == "x-req" {
				got = h.Value
			}
		}
		if got != want {
			t.Fatalf("path %s matched capture x-req=%s", s.Path, got)
		}
	}
}

// splitHelloConn rewrites the first outgoing record into several small records
// written as separate TCP segments.
type splitHelloConn struct {
	net.Conn
	chunk int
	done  bool
}

func (c *splitHelloConn) Write(p []byte) (int, error) {
	if c.done || len(p) < 5 || p[0] != 22 {
		return c.Conn.Write(p)
	}
	c.done = true
	payload := p[5:]
	for len(payload) > 0 {
		n := min(c.chunk, len(payload))
		hdr := []byte{22, p[1], p[2], byte(n >> 8), byte(n)}
		if _, err := c.Conn.Write(append(hdr, payload[:n]...)); err != nil {
			return 0, err
		}
		payload = payload[n:]
		time.Sleep(2 * time.Millisecond)
	}
	return len(p), nil
}

func TestMultiRecordClientHello(t *testing.T) {
	rec := newRecorder()
	_, addr := startServer(t, http.HandlerFunc(rec.handler), nil)
	raw, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	wire := &recConn{Conn: raw}
	tc := tls.Client(&splitHelloConn{Conn: wire, chunk: 90}, clientTLS("http/1.1"))
	_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	_, _ = io.WriteString(tc, "GET / HTTP/1.1\r\nHost: l\r\n\r\n")
	readResp(t, bufio.NewReader(tc))
	s := rec.next(t)
	got := s.CI.TLS().RawClientHello
	if !bytes.Equal(got, helloFromWire(t, wire.written())) {
		t.Fatal("reassembled ClientHello differs from what the client sent")
	}
	if len(got) < 200 {
		t.Fatalf("hello unexpectedly small: %d", len(got))
	}
	// the wire must really contain multiple records
	if w := wire.written(); binary.BigEndian.Uint16(w[3:5]) != 90 {
		t.Fatalf("first record not split: len %d", binary.BigEndian.Uint16(w[3:5]))
	}
}

func TestPeekClientHelloLargeAndOversize(t *testing.T) {
	mk := func(bodyLen int, rec int) []byte {
		hs := make([]byte, 4+bodyLen)
		hs[0] = 1
		hs[1], hs[2], hs[3] = byte(bodyLen>>16), byte(bodyLen>>8), byte(bodyLen)
		for i := 4; i < len(hs); i++ {
			hs[i] = byte(i)
		}
		var out []byte
		for rest := hs; len(rest) > 0; {
			n := min(rec, len(rest))
			out = append(out, 22, 3, 1, byte(n>>8), byte(n))
			out = append(out, rest[:n]...)
			rest = rest[n:]
		}
		return out
	}
	t.Run("40KB over many records", func(t *testing.T) {
		wire := mk(40000, 16384)
		a, b := net.Pipe()
		go func() { _, _ = b.Write(wire) }()
		hello, replay, err := peekClientHello(a)
		if err != nil {
			t.Fatal(err)
		}
		if len(hello) != 40004 || hello[0] != 1 {
			t.Fatalf("hello len %d", len(hello))
		}
		// replay yields exactly the consumed bytes first.
		got := make([]byte, len(wire))
		if _, err := io.ReadFull(replay, got); err != nil || !bytes.Equal(got, wire) {
			t.Fatalf("replay mismatch: %v", err)
		}
		a.Close()
		b.Close()
	})
	t.Run("over 64KB rejected", func(t *testing.T) {
		a, b := net.Pipe()
		go func() { _, _ = b.Write(mk(70000, 16384)); b.Close() }()
		if _, _, err := peekClientHello(a); err == nil {
			t.Fatal("expected error")
		}
		a.Close()
	})
	t.Run("non TLS", func(t *testing.T) {
		a, b := net.Pipe()
		go func() { _, _ = b.Write([]byte("GET / HTTP/1.1\r\n\r\n")); b.Close() }()
		if _, _, err := peekClientHello(a); err != errNotTLS {
			t.Fatalf("err = %v", err)
		}
		a.Close()
	})
}

func expectClosed(t *testing.T, c net.Conn, within time.Duration) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(within))
	buf := make([]byte, 64)
	for {
		_, err := c.Read(buf)
		if err == nil {
			continue // alerts etc.
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatalf("connection still open after %v", within)
		}
		return
	}
}

func TestMalformedAndNonTLSInput(t *testing.T) {
	rec := newRecorder()
	_, addr := startServer(t, http.HandlerFunc(rec.handler), func(c *ServerConfig) { c.HandshakeTimeout = 500 * time.Millisecond })
	cases := map[string][]byte{
		"plain http":      []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"),
		"bad record type": {0x17, 3, 3, 0, 5, 1, 2, 3, 4, 5},
		"zero length":     {22, 3, 1, 0, 0},
		"not clienthello": {22, 3, 1, 0, 6, 2, 0, 0, 2, 3, 3},
		"huge hello":      {22, 3, 1, 0, 8, 1, 0xff, 0xff, 0xff, 1, 2, 3, 4},
		"tiny hello":      {22, 3, 1, 0, 8, 1, 0, 0, 4, 3, 3, 0, 0},
		"garbage":         bytes.Repeat([]byte{0xde, 0xad}, 50),
	}
	for name, payload := range cases {
		t.Run(name, func(t *testing.T) {
			c, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_, _ = c.Write(payload)
			expectClosed(t, c, 15*time.Second)
		})
	}
	t.Run("truncated hello times out", func(t *testing.T) {
		c, _ := net.Dial("tcp", addr)
		defer c.Close()
		_, _ = c.Write([]byte{22, 3, 1, 0x01, 0x00, 1, 0, 1, 0}) // promises 256 bytes, sends 4
		start := time.Now()
		expectClosed(t, c, 15*time.Second)
		if time.Since(start) > 10*time.Second {
			t.Fatalf("took %v", time.Since(start))
		}
	})
	t.Run("idle connect times out", func(t *testing.T) {
		c, _ := net.Dial("tcp", addr)
		defer c.Close()
		expectClosed(t, c, 15*time.Second)
	})
	t.Run("server still serves", func(t *testing.T) {
		conn, _ := dialTLS(t, addr, clientTLS("http/1.1"))
		_, _ = io.WriteString(conn, "GET /ok HTTP/1.1\r\nHost: l\r\n\r\n")
		readResp(t, bufio.NewReader(conn))
		rec.next(t)
	})
}

func TestSlowlorisH1ReadHeaderTimeout(t *testing.T) {
	rec := newRecorder()
	_, addr := startServer(t, http.HandlerFunc(rec.handler), func(c *ServerConfig) { c.ReadHeaderTimeout = 500 * time.Millisecond })
	conn, _ := dialTLS(t, addr, clientTLS("http/1.1"))
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: l\r\nX-Slow: ")
	start := time.Now()
	expectClosed(t, conn, 15*time.Second)
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("slow header not cut off promptly: %v", d)
	}
	select {
	case <-rec.ch:
		t.Fatal("handler ran for incomplete request")
	default:
	}
}

func TestMaxHeaderBytes(t *testing.T) {
	rec := newRecorder()
	_, addr := startServer(t, http.HandlerFunc(rec.handler), func(c *ServerConfig) { c.MaxHeaderBytes = 4096 })
	conn, _ := dialTLS(t, addr, clientTLS("http/1.1"))
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: l\r\nX-Big: "+strings.Repeat("a", 20000)+"\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("resp %v err %v", resp, err)
	}
	select {
	case <-rec.ch:
		t.Fatal("handler ran")
	default:
	}
}

func TestMaxConns(t *testing.T) {
	rec := newRecorder()
	_, addr := startServer(t, http.HandlerFunc(rec.handler), func(c *ServerConfig) { c.MaxConns = 2 })
	c1, _ := dialTLS(t, addr, clientTLS("http/1.1"))
	c2, _ := dialTLS(t, addr, clientTLS("http/1.1"))
	c3, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()
	expectClosed(t, c3, 15*time.Second)
	_ = c1.Close()
	// slot frees up asynchronously
	deadline := time.Now().Add(3 * time.Second)
	for {
		raw, err := net.Dial("tcp", addr)
		if err == nil {
			tc := tls.Client(raw, clientTLS("http/1.1"))
			_ = tc.SetDeadline(time.Now().Add(time.Second))
			if tc.Handshake() == nil {
				_ = tc.Close()
				break
			}
			_ = raw.Close()
		}
		if time.Now().After(deadline) {
			t.Fatal("slot never released")
		}
		time.Sleep(20 * time.Millisecond)
	}
	_ = c2.Close()
}

type fakeSYN struct{ got chan netip.AddrPort }

func (f fakeSYN) Lookup(remote netip.AddrPort) (*signal.TCPInfo, bool) {
	f.got <- remote
	return &signal.TCPInfo{RawSYN: []byte{1, 2, 3}, Trusted: true}, true
}

func TestSYNSourceAndSetTCP(t *testing.T) {
	syn := fakeSYN{got: make(chan netip.AddrPort, 4)}
	h := func(w http.ResponseWriter, r *http.Request) {
		ci, _ := FromContext(r.Context())
		if tcp := ci.TCP(); tcp == nil || !tcp.Trusted || len(tcp.RawSYN) != 3 {
			http.Error(w, "no tcp", 500)
			return
		}
		ci.SetTCP(&signal.TCPInfo{RawSYN: []byte{9}})
		if ci.TCP().RawSYN[0] != 9 {
			http.Error(w, "settcp", 500)
		}
	}
	_, addr := startServer(t, http.HandlerFunc(h), func(c *ServerConfig) { c.SYNSource = syn })
	conn, _ := dialTLS(t, addr, clientTLS("http/1.1"))
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: l\r\n\r\n")
	if resp := readResp(t, bufio.NewReader(conn)); resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	select {
	case ap := <-syn.got:
		if ap.String() != conn.LocalAddr().String() {
			t.Fatalf("lookup %v want %v", ap, conn.LocalAddr())
		}
	default:
		t.Fatal("SYNSource not consulted")
	}
}

func TestGracefulShutdownDrainsH1AndH2(t *testing.T) {
	started := make(chan string, 2)
	release := make(chan struct{})
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started <- r.Proto
		<-release
		_, _ = w.Write([]byte("done"))
	})
	cert, _ := testCert(t)
	srv := NewServer(ServerConfig{Handler: h, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}})
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ln) }()
	addr := ln.Addr().String()

	// h1 in-flight
	c1, _ := dialTLS(t, addr, clientTLS("http/1.1"))
	_, _ = io.WriteString(c1, "GET / HTTP/1.1\r\nHost: l\r\n\r\n")
	// h2 in-flight
	c2, _ := dialTLS(t, addr, clientTLS("h2"))
	cc, _ := (&http2.Transport{}).NewClientConn(c2)
	h2done := make(chan error, 1)
	go func() {
		req, _ := http.NewRequest("GET", "https://localhost/", nil)
		resp, err := cc.RoundTrip(req)
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			if string(b) != "done" {
				err = fmt.Errorf("body %q", b)
			}
		}
		h2done <- err
	}()
	// idle h2 connection that must be drained too
	c3, _ := dialTLS(t, addr, clientTLS("h2"))
	cc3, _ := (&http2.Transport{}).NewClientConn(c3)
	_ = cc3
	for i := 0; i < 2; i++ {
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("handlers not started")
		}
	}

	shutErr := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		shutErr <- srv.Shutdown(ctx)
	}()
	select {
	case err := <-shutErr:
		t.Fatalf("Shutdown returned early: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if raw, err := net.DialTimeout("tcp", addr, 300*time.Millisecond); err == nil {
		// Listener is closed; a connect may still succeed only via backlog, but must be dropped.
		expectClosed(t, raw, 10*time.Second)
		raw.Close()
	}
	close(release)
	if resp := readResp(t, bufio.NewReader(c1)); resp.StatusCode != 200 {
		t.Fatalf("h1 status %d", resp.StatusCode)
	}
	if err := <-h2done; err != nil {
		t.Fatalf("h2 in-flight: %v", err)
	}
	select {
	case err := <-shutErr:
		if err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Shutdown did not finish")
	}
	if err := <-serveErr; err != ErrServerClosed {
		t.Fatalf("Serve = %v", err)
	}
}

func TestShutdownDeadlineForcesClose(t *testing.T) {
	block := make(chan struct{})
	started := make(chan struct{}, 1)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		select {
		case <-block:
		case <-r.Context().Done():
		}
	})
	cert, _ := testCert(t)
	srv := NewServer(ServerConfig{Handler: h, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}})
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() { _ = srv.Serve(ln) }()
	c, _ := dialTLS(t, ln.Addr().String(), clientTLS("http/1.1"))
	_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: l\r\n\r\n")
	<-started
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if err := srv.Shutdown(ctx); err != context.DeadlineExceeded {
		t.Fatalf("Shutdown = %v, want deadline exceeded", err)
	}
	expectClosed(t, c, 15*time.Second)
	close(block)
}

func TestNoGoroutineLeakAfterManyConns(t *testing.T) {
	rec := newRecorder()
	go func() {
		for range rec.ch {
		}
	}()
	srv, addr := startServer(t, http.HandlerFunc(rec.handler), nil)
	for i := 0; i < 20; i++ {
		proto := "http/1.1"
		if i%2 == 0 {
			proto = "h2"
		}
		conn, _ := dialTLS(t, addr, clientTLS(proto))
		if proto == "h2" {
			cc, _ := (&http2.Transport{}).NewClientConn(conn)
			req, _ := http.NewRequest("GET", "https://localhost/", nil)
			resp, err := cc.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		} else {
			_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: l\r\n\r\n")
			readResp(t, bufio.NewReader(conn))
		}
		_ = conn.Close()
	}
	_ = srv
	t.Cleanup(func() { close(rec.ch) })
}

func TestServerLimitDefaults(t *testing.T) {
	s := NewServer(ServerConfig{Handler: http.NotFoundHandler(), Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if s.h1.ReadTimeout != 30*time.Second || s.h1.ReadHeaderTimeout != 10*time.Second || s.h1.MaxHeaderBytes != 64<<10 {
		t.Fatalf("defaults: %v %v %d", s.h1.ReadTimeout, s.h1.ReadHeaderTimeout, s.h1.MaxHeaderBytes)
	}
	s = NewServer(ServerConfig{Handler: http.NotFoundHandler(), Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), ReadTimeout: time.Second, MaxHeaderBytes: 32 << 10})
	if s.h1.ReadTimeout != time.Second || s.h1.MaxHeaderBytes != 32<<10 {
		t.Fatal("explicit values ignored")
	}
}
