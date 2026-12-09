package transport

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"

	"antibot/decision/signal"
)

type connInfoKey struct{}
type captureKey struct{}

// maxQueued bounds the per-connection queue of captured-but-unclaimed requests.
const maxQueued = 1024

// ConnInfo is the per-connection capture state. Obtain it inside a handler
// with FromContext(r.Context()). All methods are safe for concurrent use.
type ConnInfo struct {
	tlsInfo *signal.TLSInfo
	state   tls.ConnectionState
	remote  netip.AddrPort
	tcp     atomic.Pointer[signal.TCPInfo]
	rtt     *rttReader // nil unless ServerConfig.RTTEnabled on Linux

	h1 *h1Parser // exactly one of h1/h2 is set
	h2 *h2Parser

	maxHdr int

	mu     sync.Mutex
	queue  []capEntry
	frames []signal.H2Frame // connection preface frames up to the first HEADERS
	seq    bool             // true for HTTP/1.1: requests are strictly sequential
}

// capEntry is one captured request head awaiting its handler.
type capEntry struct {
	method, target string
	headers        []signal.Header
	pseudo         []string // h2 only
}

// capture is the resolved result for one request, stored in its context.
type capture struct {
	headers []signal.Header
	h2      *signal.H2Info
}

func newConnInfo(maxHdr int) *ConnInfo { return &ConnInfo{maxHdr: maxHdr} }

// FromContext returns the ConnInfo for the connection that carries the request
// whose context is ctx. It works on r.Context() inside the Server's Handler.
func FromContext(ctx context.Context) (*ConnInfo, bool) {
	ci, ok := ctx.Value(connInfoKey{}).(*ConnInfo)
	return ci, ok && ci != nil
}

// TLS returns the captured TLS facts (raw ClientHello, SNI, ALPN, version).
// The result must be treated as read-only.
func (ci *ConnInfo) TLS() *signal.TLSInfo { return ci.tlsInfo }

// RemoteAddr returns the raw socket peer.
func (ci *ConnInfo) RemoteAddr() netip.AddrPort { return ci.remote }

// SetTCP attaches the TCP SYN facts for this connection.
func (ci *ConnInfo) SetTCP(t *signal.TCPInfo) { ci.tcp.Store(t) }

// TCP returns the TCP SYN facts, or nil when unavailable.
func (ci *ConnInfo) TCP() *signal.TCPInfo { return ci.tcp.Load() }

// RequestCapture returns the wire-order request headers for this request and,
// for HTTP/2, the connection's initial frames plus this request's
// pseudo-header order. HTTP/2 pseudo-headers are not included in headers.
// Header names are exactly as sent (HTTP/2: lowercase). It never blocks and is
// best-effort: it returns (nil, nil) when nothing could be matched (e.g. a
// connection upgraded away from HTTP/1.1, or a malformed head the passive
// parser rejected). Results must be treated as read-only.
func (ci *ConnInfo) RequestCapture(r *http.Request) ([]signal.Header, *signal.H2Info) {
	if c, ok := r.Context().Value(captureKey{}).(*capture); ok && c != nil {
		return c.headers, c.h2
	}
	c := ci.resolve(r)
	return c.headers, c.h2
}

// resolve claims the oldest queued capture matching (method, request-target).
func (ci *ConnInfo) resolve(r *http.Request) *capture {
	ci.mu.Lock()
	defer ci.mu.Unlock()
	target := r.RequestURI
	for i := range ci.queue {
		e := &ci.queue[i]
		if e.method != r.Method || e.target != target {
			continue
		}
		c := &capture{headers: e.headers}
		if ci.h2 != nil {
			c.h2 = &signal.H2Info{Frames: ci.frames, PseudoHeaderOrder: e.pseudo}
		}
		drop := 1
		if ci.seq {
			drop = i + 1 // earlier entries can never be claimed
		}
		ci.dropFront(i+1-drop, drop)
		return c
	}
	return &capture{}
}

// dropFront removes n entries starting at index from.
func (ci *ConnInfo) dropFront(from, n int) {
	copy(ci.queue[from:], ci.queue[from+n:])
	for k := len(ci.queue) - n; k < len(ci.queue); k++ {
		ci.queue[k] = capEntry{}
	}
	ci.queue = ci.queue[:len(ci.queue)-n]
}

func (ci *ConnInfo) push(e capEntry) {
	ci.mu.Lock()
	if len(ci.queue) >= maxQueued {
		ci.dropFront(0, 1)
	}
	ci.queue = append(ci.queue, e)
	ci.mu.Unlock()
}

func (ci *ConnInfo) setFrames(f []signal.H2Frame) {
	ci.mu.Lock()
	ci.frames = f
	ci.mu.Unlock()
}

// captureHandler resolves the capture eagerly (so unclaimed entries never
// pile up), stores it in the request context and fills r.TLS when absent.
func captureHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ci, ok := FromContext(r.Context()); ok {
			c := ci.resolve(r)
			r = r.WithContext(context.WithValue(r.Context(), captureKey{}, c))
			if r.TLS == nil {
				r.TLS = &ci.state
			}
		}
		next.ServeHTTP(w, r)
	})
}
