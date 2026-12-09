package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sort"
	"strconv"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"antibot/decision/signal"
	"antibot/edge/internal/config"
	edgequic "antibot/edge/internal/quic"
)

// transportOf maps r.Proto to the transport label of architecture 17.1.
func transportOf(proto string) string {
	switch proto {
	case "HTTP/3.0", "HTTP/3":
		return "h3"
	case "HTTP/2.0", "HTTP/2":
		return "h2"
	}
	return "h1"
}

// quicFingerprinter is implemented by the ConnSource of an HTTP/3 connection.
type quicFingerprinter interface {
	QUICFingerprint() (ja4q, qtp string)
}

type h3ConnKey struct{}

// h3Conn is the per-connection capture state of an HTTP/3 connection. It
// implements ConnSource: there is no wire-order header capture or TCP SYN for
// QUIC, and the raw ClientHello is deliberately not exposed as rc.TLS.RawClientHello
// (the TCP/TLS JA3/JA4 profiles describe TLS-over-TCP hellos; QUIC hellos are
// judged by signals/l1quic instead).
type h3Conn struct {
	tls signal.TLSInfo
	res *edgequic.Result
}

func (c *h3Conn) TLS() *signal.TLSInfo { return &c.tls }
func (c *h3Conn) TCP() *signal.TCPInfo { return nil }

// RequestCapture returns the request headers sorted by name: HTTP/3 delivers them
// as a map, so the wire order is unknown (signals must not judge order on h3).
func (c *h3Conn) RequestCapture(r *http.Request) ([]signal.Header, *signal.H2Info) {
	hs := make([]signal.Header, 0, len(r.Header))
	for k, vs := range r.Header {
		for _, v := range vs {
			hs = append(hs, signal.Header{Name: k, Value: v})
		}
	}
	sort.Slice(hs, func(i, j int) bool { return hs[i].Name < hs[j].Name })
	return hs, nil
}

// QUICFingerprint implements quicFingerprinter.
func (c *h3Conn) QUICFingerprint() (ja4q, qtp string) {
	if c.res == nil {
		return "", ""
	}
	return c.res.JA4Q, c.res.QTP
}

func h3ConnFromContext(ctx context.Context) (ConnSource, bool) {
	c, ok := ctx.Value(h3ConnKey{}).(*h3Conn)
	return c, ok && c != nil
}

// HTTP3 is a running HTTP/3 listener.
type HTTP3 struct {
	srv   *http3.Server
	udp   net.PacketConn
	store *edgequic.Store
	log   *slog.Logger
}

// Addr returns the UDP address the listener is bound to.
func (s *HTTP3) Addr() net.Addr { return s.udp.LocalAddr() }

// Store returns the QUIC Initial capture store.
func (s *HTTP3) Store() *edgequic.Store { return s.store }

// StartHTTP3 serves handler over HTTP/3 on a UDP socket bound to addr (the HTTPS
// address, ephemeral ports allowed) with tlsConf's certificates, capturing client
// Initial packets for ja4q/qtp when capture is true (AB_QUIC_CAPTURE=1). With capture false
// HTTP/3 is served on the bare UDP socket: nothing is recorded and Store().Lookup returns nil,
// so the l1.quic.* signals stay silent. Errors from the serve loop other than a normal
// shutdown are sent to errc. The listener ends with Shutdown.
func StartHTTP3(addr string, tlsConf *tls.Config, handler http.Handler, log *slog.Logger, errc chan<- error, capture bool) (*HTTP3, error) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("http3 address: %w", err)
	}
	udp, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, fmt.Errorf("listen http3: %w", err)
	}
	store := edgequic.NewStore(0, 0)
	var pc net.PacketConn = udp
	if capture {
		pc = edgequic.WrapPacketConn(udp, store)
	} else {
		log.Info("QUIC Initial capture off (AB_QUIC_CAPTURE=0): l1.quic.* signals are silent")
	}
	conf := tlsConf.Clone()
	conf.MinVersion = tls.VersionTLS13 // QUIC requires TLS 1.3
	srv := &http3.Server{
		Handler:           handler,
		TLSConfig:         conf,
		QUICConfig:        &quic.Config{Allow0RTT: false, MaxIdleTimeout: 60 * time.Second},
		IdleTimeout:       idleTimeout,
		ReadHeaderTimeout: readHeaderTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		Logger:            slog.New(slog.NewTextHandler(discard{}, nil)),
		ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
			hc := &h3Conn{res: store.Lookup(c.RemoteAddr())}
			cs := c.ConnectionState().TLS
			hc.tls = signal.TLSInfo{ServerName: cs.ServerName, NegotiatedALPN: cs.NegotiatedProtocol, NegotiatedVersion: cs.Version}
			return context.WithValue(ctx, h3ConnKey{}, hc)
		},
	}
	s := &HTTP3{srv: srv, udp: udp, store: store, log: log}
	go func() {
		if err := srv.Serve(pc); err != nil && !errors.Is(err, http.ErrServerClosed) {
			select {
			case errc <- fmt.Errorf("http3: %w", err):
			default:
			}
		}
	}()
	return s, nil
}

// Shutdown stops accepting connections, drains requests until ctx ends, then closes the socket.
func (s *HTTP3) Shutdown(ctx context.Context) error {
	err := s.srv.Shutdown(ctx)
	if err != nil {
		_ = s.srv.Close()
	}
	_ = s.udp.Close()
	return err
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

// withHSTS sets Strict-Transport-Security on every response (architecture 18.5). It must only wrap HTTPS and HTTP/3
// handlers, never the plain-HTTP one. An empty value returns next unchanged.
func withHSTS(next http.Handler, value string) http.Handler {
	if value == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", value)
		next.ServeHTTP(w, r)
	})
}

// withAltSvc advertises HTTP/3 on TCP HTTPS responses.
func withAltSvc(next http.Handler, altPort int) http.Handler {
	v := `h3=":` + strconv.Itoa(altPort) + `"; ma=86400`
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Alt-Svc", v)
		next.ServeHTTP(w, r)
	})
}

// altPortFor returns the port advertised in Alt-Svc: AB_HTTP3_ALT_PORT or the HTTPS listen port.
func altPortFor(cfg config.HTTP3Config, httpsAddr string) int {
	if cfg.AltPort > 0 {
		return cfg.AltPort
	}
	if _, ps, err := net.SplitHostPort(httpsAddr); err == nil {
		if n, err := strconv.Atoi(ps); err == nil && n > 0 {
			return n
		}
	}
	return 443
}
