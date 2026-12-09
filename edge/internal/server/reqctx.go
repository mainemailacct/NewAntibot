package server

import (
	"context"
	"net/http"
	"net/netip"
	"strings"

	"github.com/google/uuid"

	"antibot/decision/fingerprint/tcpfp"
	"antibot/decision/signal"
	"antibot/decision/signals/l1tls"
	"antibot/decision/signals/l2http"
)

// ConnSource exposes per-connection capture state (TLS ClientHello, TCP SYN,
// wire-order headers). The transport server (T-008) provides the real one;
// without it the edge falls back to net/http's view of the request.
type ConnSource interface {
	TLS() *signal.TLSInfo
	TCP() *signal.TCPInfo
	RequestCapture(r *http.Request) ([]signal.Header, *signal.H2Info)
}

// ConnLookup finds the ConnSource for a request context.
type ConnLookup func(ctx context.Context) (ConnSource, bool)

const (
	testHeaderPrefix = "x-ab-test-"
	testIPCookie     = "__ab_test_ip"
)

// connOf returns the ConnSource of r's connection, if the transport provides one.
func (h *Handler) connOf(r *http.Request) ConnSource {
	if h.connLookup == nil {
		return nil
	}
	if c, ok := h.connLookup(r.Context()); ok {
		return c
	}
	return nil
}

// clientIP resolves the client address: the socket peer, or the right-most
// untrusted X-Forwarded-For hop when the peer is a trusted proxy, or the dev
// test header when explicitly enabled in dev.
func (h *Handler) clientIP(r *http.Request) (remote netip.AddrPort, client netip.Addr) {
	remote, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		if a, aerr := netip.ParseAddr(r.RemoteAddr); aerr == nil {
			remote = netip.AddrPortFrom(a, 0)
		}
	}
	peer := remote.Addr().Unmap()
	client = peer
	if h.cfg.DevTrustTestHeaders && h.cfg.IsDev() {
		if v := strings.TrimSpace(r.Header.Get("X-AB-Test-Client-IP")); v != "" {
			if a, err := netip.ParseAddr(v); err == nil {
				return remote, a.Unmap()
			}
		}
		// __ab_test_ip cookie set by /__ab/dev/as-ip (the header wins when both are present).
		if c, err := r.Cookie(testIPCookie); err == nil {
			if a, err := netip.ParseAddr(strings.TrimSpace(c.Value)); err == nil {
				return remote, a.Unmap()
			}
		}
	}
	if peer.IsValid() && h.isTrustedProxy(peer) {
		if xff := r.Header.Values("X-Forwarded-For"); len(xff) > 0 {
			hops := strings.Split(strings.Join(xff, ","), ",")
			for i := len(hops) - 1; i >= 0; i-- {
				a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
				if err != nil {
					break // malformed hop: stop trusting the chain here
				}
				a = a.Unmap()
				client = a
				if !h.isTrustedProxy(a) {
					break
				}
			}
		}
	}
	if !client.IsValid() {
		client = netip.IPv4Unspecified()
	}
	return remote, client
}

func (h *Handler) isTrustedProxy(a netip.Addr) bool {
	for _, p := range h.cfg.TrustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// newRequestContext builds the signal.RequestContext for r. Test headers are
// removed from r.Header and from the captured header list.
func (h *Handler) newRequestContext(r *http.Request) *signal.RequestContext {
	remote, client := h.clientIP(r)
	rc := &signal.RequestContext{
		RequestID:  newID(),
		ReceivedAt: h.now(),
		ClientIP:   client,
		IPHash:     signal.HashIP(h.cfg.IPHashKey, client),
		RemoteAddr: remote,
		Method:     r.Method,
		Host:       r.Host,
		Path:       r.URL.Path,
		RawQuery:   r.URL.RawQuery,
		Proto:      r.Proto,
		UserAgent:  r.UserAgent(),
		Phase:      signal.PhaseRequest,
	}
	if rc.Proto == "" {
		rc.Proto = "HTTP/1.1"
	}
	rc.Transport = transportOf(rc.Proto)
	for k := range r.Header {
		if len(k) >= len(testHeaderPrefix) && strings.EqualFold(k[:len(testHeaderPrefix)], testHeaderPrefix) {
			delete(r.Header, k)
		}
	}
	var cs ConnSource
	if h.connLookup != nil {
		if c, ok := h.connLookup(r.Context()); ok {
			cs = c
		}
	}
	if cs != nil {
		rc.TLS = cs.TLS()
		rc.TCP = cs.TCP()
		hdrs, h2 := cs.RequestCapture(r)
		rc.H2 = h2
		rc.Headers = filterTestHeaders(hdrs)
	} else {
		rc.Headers = make([]signal.Header, 0, len(r.Header))
		for k, vs := range r.Header {
			for _, v := range vs {
				rc.Headers = append(rc.Headers, signal.Header{Name: k, Value: v})
			}
		}
	}
	if cks := r.Cookies(); len(cks) > 0 {
		rc.Cookies = make(map[string]string, len(cks))
		for _, c := range cks {
			if _, dup := rc.Cookies[c.Name]; !dup {
				rc.Cookies[c.Name] = c.Value
			}
		}
	}
	delete(rc.Cookies, testIPCookie) // dev hook cookie: never visible to collectors
	rc.Attrs = make(map[string]string, 12)
	rc.Attrs["transport"] = rc.Transport
	if q, ok := cs.(quicFingerprinter); ok {
		if ja4q, qtp := q.QUICFingerprint(); ja4q != "" || qtp != "" {
			rc.Attrs["ja4q"], rc.Attrs["qtp"] = ja4q, qtp
		}
	}
	return rc
}

// setFingerprints stores the edge-computed fingerprints in rc.Attrs (before
// Decide; never after).
func (h *Handler) setFingerprints(rc *signal.RequestContext) {
	if ja4, ja3 := l1tls.Fingerprints(rc); ja4 != "" {
		rc.Attrs["ja4"], rc.Attrs["ja3"] = ja4, ja3
	}
	if h2, hfp := l2http.Fingerprints(rc); h2 != "" || hfp != "" {
		if h2 != "" {
			rc.Attrs["h2_fp"] = h2
		}
		if hfp != "" {
			rc.Attrs["header_fp"] = hfp
		}
	}
	if rc.TCP != nil && rc.TCP.Trusted && len(rc.TCP.RawSYN) > 0 {
		if syn, err := tcpfp.ParseSYN(rc.TCP.RawSYN); err == nil {
			rc.Attrs["tcp_os"] = tcpfp.GuessOS(syn).Family
		}
	}
}

func filterTestHeaders(in []signal.Header) []signal.Header {
	out := in[:0:0]
	for _, hd := range in {
		if len(hd.Name) >= len(testHeaderPrefix) && strings.EqualFold(hd.Name[:len(testHeaderPrefix)], testHeaderPrefix) {
			continue
		}
		out = append(out, hd)
	}
	return out
}

func newID() string {
	id, err := uuid.NewV7()
	if err != nil {
		return uuid.NewString()
	}
	return id.String()
}

// setAttrs validates the device and clearance cookies and records the facts in
// rc.Attrs. It returns the device ID to set (minted if missing/invalid).
func (h *Handler) setAttrs(rc *signal.RequestContext) (deviceID string) {
	if v, ok := rc.Cookies[deviceCookie]; ok && h.sig.validDeviceID(v) {
		deviceID = v
	} else {
		deviceID = h.sig.newDeviceID()
		rc.Attrs["device_id_new"] = "1"
	}
	rc.Attrs["device_id"] = deviceID
	if v, ok := rc.Cookies[clearanceCookie]; ok {
		rc.Attrs["clearance"] = h.sig.checkClearance(v, rc.IPHash, deviceID, rc.ReceivedAt)
	} else {
		rc.Attrs["clearance"] = ""
	}
	return deviceID
}
