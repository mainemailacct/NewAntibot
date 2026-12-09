// Package transport is the edge's HTTPS server layer. It exposes, per request,
// data Go's standard server hides: the raw TLS ClientHello, the HTTP/2
// connection-preface frames and the request headers in wire order.
//
// # How it works
//
// Server.Serve runs its own accept loop. For every TCP connection it
//
//  1. reads TLS records until the complete ClientHello handshake message is
//     buffered (bounded by size and the handshake deadline),
//  2. replays the buffered bytes into a crypto/tls server and handshakes,
//  3. wraps the resulting *tls.Conn in a "tap" that passively parses the
//     decrypted client byte stream (HTTP/1.1 request heads, or HTTP/2 frames
//     plus a per-connection HPACK decoder),
//  4. hands the tapped conn to x/net/http2 (ALPN "h2") or to a net/http server
//     fed through an in-memory listener (everything else).
//
// Handlers receive requests whose conn is not a *tls.Conn, so net/http cannot
// populate everything it normally would. The transport therefore fills
// Request.TLS itself, but handlers should use FromContext(r.Context()) and the
// ConnInfo methods as the source of truth.
package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"

	"antibot/decision/signal"
)

// SYNSource looks up the captured TCP SYN for a client address (implemented by
// edge/internal/capture/syn).
type SYNSource interface {
	Lookup(remote netip.AddrPort) (*signal.TCPInfo, bool)
}

// ServerConfig configures a Server.
type ServerConfig struct {
	Handler   http.Handler
	TLSConfig *tls.Config // should offer ALPN "h2","http/1.1" (filled in when NextProtos is empty)
	SYNSource SYNSource   // may be nil

	HandshakeTimeout  time.Duration // ClientHello peek + TLS handshake; default 5s
	ReadHeaderTimeout time.Duration // default 10s
	ReadTimeout       time.Duration // whole request (headers + body); default 30s
	IdleTimeout       time.Duration // default 60s
	MaxConns          int           // 0 = unlimited; extra connections are closed at accept
	// MaxHeaderBytes bounds request header size for both protocols (and the
	// capture buffers). Default 64 KiB.
	MaxHeaderBytes int
	// RTTEnabled lets ConnInfo.TCPRTT read TCP_INFO from the accepted socket
	// (Linux only; AB_RTT_ENABLED). Off by default.
	RTTEnabled bool
	Logger     *slog.Logger
}

// Server is the capturing HTTPS server. Create it with NewServer.
type Server struct {
	cfg    ServerConfig
	tlsCfg *tls.Config
	h1     *http.Server
	h2     *http2.Server
	h1ln   *chanListener

	startOnce sync.Once
	done      chan struct{}
	closing   atomic.Bool

	mu        sync.Mutex
	listeners map[net.Listener]struct{}
	conns     map[net.Conn]struct{}

	connWG sync.WaitGroup // one per accepted conn, released when the conn closes
	goWG   sync.WaitGroup // per-conn setup goroutines + accept loops
	sem    chan struct{}  // MaxConns
}

// NewServer builds a Server from cfg, applying defaults.
func NewServer(cfg ServerConfig) *Server {
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = 5 * time.Second
	}
	if cfg.ReadHeaderTimeout <= 0 {
		cfg.ReadHeaderTimeout = 10 * time.Second
	}
	if cfg.ReadTimeout <= 0 {
		cfg.ReadTimeout = 30 * time.Second
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 60 * time.Second
	}
	if cfg.MaxHeaderBytes <= 0 {
		cfg.MaxHeaderBytes = 64 << 10
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.Handler == nil {
		cfg.Handler = http.NotFoundHandler()
	}
	s := &Server{
		cfg:       cfg,
		done:      make(chan struct{}),
		listeners: make(map[net.Listener]struct{}),
		conns:     make(map[net.Conn]struct{}),
	}
	if cfg.MaxConns > 0 {
		s.sem = make(chan struct{}, cfg.MaxConns)
	}
	if cfg.TLSConfig != nil {
		s.tlsCfg = cfg.TLSConfig.Clone()
		if len(s.tlsCfg.NextProtos) == 0 {
			s.tlsCfg.NextProtos = []string{"h2", "http/1.1"}
		}
	}
	handler := captureHandler(cfg.Handler)
	s.h1 = &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		ReadTimeout:       cfg.ReadTimeout,
		IdleTimeout:       cfg.IdleTimeout,
		MaxHeaderBytes:    cfg.MaxHeaderBytes,
		TLSNextProto:      map[string]func(*http.Server, *tls.Conn, http.Handler){},
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if tc, ok := c.(*tapConn); ok {
				return context.WithValue(ctx, connInfoKey{}, tc.info)
			}
			return ctx
		},
		ErrorLog: slog.NewLogLogger(cfg.Logger.Handler(), slog.LevelDebug),
	}
	s.h2 = &http2.Server{IdleTimeout: cfg.IdleTimeout}
	// ConfigureServer registers h2 graceful shutdown with h1.Shutdown.
	_ = http2.ConfigureServer(s.h1, s.h2)
	return s
}

// ErrServerClosed is returned by Serve after Shutdown.
var ErrServerClosed = http.ErrServerClosed

// Serve accepts connections on ln until Shutdown or a fatal accept error. It
// always closes ln before returning.
func (s *Server) Serve(ln net.Listener) error {
	if s.tlsCfg == nil {
		_ = ln.Close()
		return errors.New("transport: ServerConfig.TLSConfig is required")
	}
	s.mu.Lock()
	if s.closing.Load() {
		s.mu.Unlock()
		_ = ln.Close()
		return ErrServerClosed
	}
	s.listeners[ln] = struct{}{}
	s.goWG.Add(1)
	s.mu.Unlock()
	defer s.goWG.Done()
	defer func() {
		s.mu.Lock()
		delete(s.listeners, ln)
		s.mu.Unlock()
		_ = ln.Close()
	}()

	s.startOnce.Do(func() {
		s.h1ln = newChanListener(ln.Addr(), s.done)
		s.goWG.Add(1)
		go func() {
			defer s.goWG.Done()
			_ = s.h1.Serve(s.h1ln)
		}()
	})

	var delay time.Duration
	for {
		c, err := ln.Accept()
		if err != nil {
			if s.closing.Load() {
				return ErrServerClosed
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				if delay == 0 {
					delay = 5 * time.Millisecond
				} else if delay *= 2; delay > time.Second {
					delay = time.Second
				}
				select {
				case <-time.After(delay):
					continue
				case <-s.done:
					return ErrServerClosed
				}
			}
			return err
		}
		delay = 0
		s.accept(c)
	}
}

// accept registers c and starts its setup goroutine, enforcing MaxConns.
func (s *Server) accept(c net.Conn) {
	if s.sem != nil {
		select {
		case s.sem <- struct{}{}:
		default:
			_ = c.Close()
			return
		}
	}
	s.mu.Lock()
	if s.closing.Load() {
		s.mu.Unlock()
		if s.sem != nil {
			<-s.sem
		}
		_ = c.Close()
		return
	}
	s.conns[c] = struct{}{}
	s.connWG.Add(1)
	s.goWG.Add(1)
	s.mu.Unlock()
	cs := &connState{srv: s, raw: c}
	go func() {
		defer s.goWG.Done()
		s.handleConn(cs)
	}()
}

// connState tracks one accepted connection's lifetime.
type connState struct {
	srv  *Server
	raw  net.Conn
	once sync.Once
}

// release runs exactly once when the connection is finished.
func (cs *connState) release() {
	cs.once.Do(func() {
		s := cs.srv
		s.mu.Lock()
		delete(s.conns, cs.raw)
		s.mu.Unlock()
		if s.sem != nil {
			<-s.sem
		}
		s.connWG.Done()
	})
}

func (s *Server) handleConn(cs *connState) {
	raw := cs.raw
	_ = raw.SetDeadline(time.Now().Add(s.cfg.HandshakeTimeout))
	hello, replay, err := peekClientHello(raw)
	if err != nil {
		s.cfg.Logger.Debug("transport: clienthello rejected", "err", err)
		_ = raw.Close()
		cs.release()
		return
	}
	tc := tls.Server(replay, s.tlsCfg)
	if err := tc.Handshake(); err != nil {
		s.cfg.Logger.Debug("transport: tls handshake failed", "err", err)
		_ = raw.Close()
		cs.release()
		return
	}
	_ = raw.SetDeadline(time.Time{})

	state := tc.ConnectionState()
	ci := newConnInfo(s.cfg.MaxHeaderBytes)
	ci.tlsInfo = &signal.TLSInfo{
		RawClientHello:    hello,
		ServerName:        state.ServerName,
		NegotiatedALPN:    state.NegotiatedProtocol,
		NegotiatedVersion: state.Version,
	}
	ci.state = state
	if s.cfg.RTTEnabled {
		ci.rtt = newRTTReader(raw)
	}
	if ap, ok := addrPort(raw.RemoteAddr()); ok {
		ci.remote = ap
		if s.cfg.SYNSource != nil {
			if t, ok := s.cfg.SYNSource.Lookup(ap); ok && t != nil {
				ci.SetTCP(t)
			}
		}
	}

	if s.closing.Load() { // shutting down: do not start serving new connections
		_ = tc.Close()
		cs.release()
		return
	}
	if state.NegotiatedProtocol == "h2" {
		ci.h2 = newH2Parser(ci, s.cfg.MaxHeaderBytes)
		conn := &tapConn{Conn: tc, info: ci, parse: ci.h2.feed, cs: cs}
		ctx := context.WithValue(context.Background(), connInfoKey{}, ci)
		s.h2.ServeConn(conn, &http2.ServeConnOpts{
			Context:    ctx,
			BaseConfig: s.h1,
			Handler:    s.h1.Handler,
		})
		_ = conn.Close()
		return
	}

	ci.h1 = newH1Parser(ci, s.cfg.MaxHeaderBytes)
	conn := &tapConn{Conn: tc, info: ci, parse: ci.h1.feed, cs: cs}
	if !s.h1ln.push(conn) {
		_ = conn.Close()
	}
}

// Shutdown stops accepting, gracefully drains HTTP/1.1 and HTTP/2
// connections and waits for them to finish. If ctx expires first, remaining
// connections are closed forcibly and ctx.Err() is returned.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	if s.closing.Swap(true) {
		s.mu.Unlock()
	} else {
		close(s.done)
		for ln := range s.listeners {
			_ = ln.Close()
		}
		s.mu.Unlock()
	}

	waited := make(chan struct{})
	go func() {
		s.connWG.Wait()
		s.goWG.Wait()
		close(waited)
	}()
	// http.Server.Shutdown also runs the h2 graceful-drain hook. Connections
	// that were still handshaking when Shutdown began only register with the h2
	// server later, so the hook is re-run until everything has drained.
	for {
		slice, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
		_ = s.h1.Shutdown(slice)
		cancel()
		select {
		case <-waited:
			return nil
		case <-ctx.Done():
			s.forceClose()
			_ = s.h1.Close()
			select {
			case <-waited:
			case <-time.After(2 * time.Second):
			}
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// Close immediately closes all listeners and connections.
func (s *Server) Close() error {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := s.Shutdown(ctx)
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

func (s *Server) forceClose() {
	s.mu.Lock()
	cs := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		cs = append(cs, c)
	}
	s.mu.Unlock()
	for _, c := range cs {
		_ = c.Close()
	}
}

func addrPort(a net.Addr) (netip.AddrPort, bool) {
	if ta, ok := a.(*net.TCPAddr); ok {
		ap := ta.AddrPort()
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
	}
	if a != nil {
		if ap, err := netip.ParseAddrPort(a.String()); err == nil {
			return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
		}
	}
	return netip.AddrPort{}, false
}

// chanListener feeds connections to net/http through a channel.
type chanListener struct {
	addr net.Addr
	ch   chan net.Conn
	done <-chan struct{}
}

func newChanListener(addr net.Addr, done <-chan struct{}) *chanListener {
	return &chanListener{addr: addr, ch: make(chan net.Conn), done: done}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

// Close is a no-op: the listener is closed by Server.done.
func (l *chanListener) Close() error   { return nil }
func (l *chanListener) Addr() net.Addr { return l.addr }

func (l *chanListener) push(c net.Conn) bool {
	select {
	case l.ch <- c:
		return true
	case <-l.done:
		return false
	}
}
