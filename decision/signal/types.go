// Package signal defines the core types shared by the decision engine, the
// enrichment layer, the signal collectors and the edge (architecture §5).
package signal

import (
	"context"
	"net/netip"
	"time"
)

// Layer identifies the detection layer a signal belongs to.
type Layer uint8

// Detection layers.
const (
	LayerNetwork     Layer = 1
	LayerHTTP        Layer = 2
	LayerBrowser     Layer = 3
	LayerDevice      Layer = 4
	LayerConsistency Layer = 5
	LayerBehavior    Layer = 6
	LayerChallenge   Layer = 7
	LayerApplication Layer = 8
)

// Valid reports whether l is one of the defined layers.
func (l Layer) Valid() bool { return l >= LayerNetwork && l <= LayerApplication }

// Category classifies the kind of traffic a signal indicates.
type Category string

// Traffic categories.
const (
	CatNone             Category = ""
	CatDatacenter       Category = "datacenter"
	CatHeadless         Category = "headless"
	CatResidentialProxy Category = "residential_proxy"
	CatProxy            Category = "proxy"
	CatClickFarm        Category = "click_farm"
	CatTor              Category = "tor"
	CatAutomationTool   Category = "automation_tool"
	CatKnownBad         Category = "known_bad"
	CatVerifiedAgent    Category = "verified_agent"
	CatUnknownBot       Category = "unknown_bot"
	CatSpoofedClient    Category = "spoofed_client" // a client that misrepresents what it is (e.g. QUIC fingerprint vs User-Agent)
)

// Veto lets a signal override scoring.
type Veto uint8

// Veto values.
const (
	VetoNone  Veto = 0
	VetoAllow Veto = 1
	VetoBot   Veto = 2
)

// Def describes a signal. DefaultWeight is in log-odds points at Score=1,
// Confidence=1. Negative weights are allowed for trust signals (e.g.
// residential ISP, valid clearance).
//
// Veto is a documentation hint for the signal catalogue (contracts/signal-catalog.json):
// VetoAllow/VetoBot when the signal can emit that veto, VetoNone otherwise. It
// does not affect scoring - vetoes come from Signal.Veto.
type Def struct {
	ID            string
	Layer         Layer
	DefaultWeight float64
	Category      Category
	Description   string
	Veto          Veto
}

// Signal is one observation emitted by a collector.
type Signal struct {
	ID         string // "l{layer}.{area}.{name}", e.g. "l1.asn.datacenter"
	Layer      Layer
	Score      float64 // [0,1] strength
	Confidence float64 // [0,1]
	Veto       Veto
	Category   Category          // overrides Def.Category when non-empty
	Detail     string            // human-readable, no PII
	Evidence   map[string]string // small, no PII
}

// Header is one HTTP header as seen on the wire.
type Header struct{ Name, Value string } // Name exactly as on the wire (h2: lowercase)

// TLSInfo carries the captured TLS handshake facts.
type TLSInfo struct {
	RawClientHello    []byte // handshake message starting at HandshakeType (0x01), reassembled across records
	ServerName        string
	NegotiatedALPN    string
	NegotiatedVersion uint16
}

// TCPInfo carries the captured TCP SYN.
type TCPInfo struct {
	RawSYN  []byte // IPv4/IPv6 header + TCP header of the client's SYN
	Trusted bool   // false when the SYN came through a NAT/proxy we know rewrites it
}

// H2Frame is a raw HTTP/2 frame sent by the client.
type H2Frame struct {
	Type, Flags uint8
	StreamID    uint32
	Payload     []byte
}

// H2Info carries captured HTTP/2 connection facts.
type H2Info struct {
	Frames            []H2Frame // all frames the client sent before (and including) the first HEADERS frame on the connection
	PseudoHeaderOrder []string  // e.g. [":method", ":authority", ":scheme", ":path"] for THIS request
}

// ASNClass classifies an autonomous system.
// One of "residential"|"mobile"|"datacenter"|"hosting"|"education"|"government"|"business"|"unknown".
type ASNClass string

// DeviceInfo is the device/browser derived from the UA and Client Hints.
type DeviceInfo struct {
	Type           string // "mobile"|"tablet"|"desktop"|"bot"|"unknown"
	OS             string // "ios"|"android"|"windows"|"macos"|"linux"|"chromeos"|"other"
	OSVersion      string
	Browser        string // "chrome"|"edge"|"firefox"|"safari"|"opera"|"samsung"|"webview"|"other"
	BrowserVersion string
	BrowserMajor   int
	InApp          string // "facebook"|"instagram"|"tiktok"|"linkedin"|"" ...
}

// Enrichment holds facts derived from the client IP and UA.
type Enrichment struct {
	Country, Region, City, Timezone string // Country = ISO-3166 alpha-2 or ""
	ASN                             uint32
	ASOrg                           string
	ASNClass                        ASNClass
	IsPrivate                       bool // RFC1918/loopback/CGNAT-range/ULA - never penalize on IP-based signals
	Device                          DeviceInfo
}

// RequestContext is everything known about a request when Decide() runs.
type RequestContext struct {
	RequestID  string
	ReceivedAt time.Time
	ClientIP   netip.Addr     // after trusted-proxy / dev test-header resolution
	IPHash     string         // see HashIP
	RemoteAddr netip.AddrPort // raw socket peer

	Method, Host, Path, RawQuery, Proto string // Proto "HTTP/1.1" | "HTTP/2.0" | "HTTP/3.0"

	// Transport is the HTTP transport of the request: "h1", "h2" or "h3" (architecture 17.1; attr "transport").
	Transport string

	Headers   []Header // wire order
	UserAgent string
	Cookies   map[string]string
	TLS       *TLSInfo // nil if plain HTTP
	TCP       *TCPInfo // nil if unavailable
	H2        *H2Info  // nil unless HTTP/2
	Enrich    Enrichment

	OrgID, LinkID string
	// Attrs holds edge-computed facts. Keys set by the edge before Decide():
	//   "device_id"     validated value of the __ab_id device cookie (signed random ID, 1 year, HttpOnly, Secure, SameSite=Lax)
	//   "device_id_new" "1" when the edge minted a new device ID on this request
	//   "clearance"     "valid" | "invalid" | "" (challenge clearance cookie __ab_clr)
	//   "ja4", "ja3", "h2_fp", "header_fp"  fingerprints computed by the edge (when available)
	//   "transport"     "h1" | "h2" | "h3"
	//   "ja4q", "qtp"   QUIC client fingerprints (HTTP/3 only; architecture 17.1)
	// Dev test headers (x-ab-test-*) are removed from Headers before collectors run.
	Attrs map[string]string

	// Phase is the decision phase; "" is treated as PhaseRequest (M1 behaviour).
	Phase Phase
	// Sensor is the decoded sensor payload (architecture 15.3); nil in the
	// request phase and for no-JS visitors.
	Sensor *SensorData
	// Prior holds the phase-1 signals replayed into the sensor-phase score.
	Prior []Signal
	// Beacon is the landing-page beacon payload (architecture 16.6); set only in PhaseBeacon.
	Beacon *BeaconData
	// Behavior is the L6 data of the current phase whatever its source (sensor payload l6,
	// PoW/puzzle verify body l6, or beacon l6), set by the edge; the only field
	// signals/l6behavior reads (architecture 16.8).
	Behavior *Behavior
}

// Enricher fills rc.Enrich.
type Enricher interface {
	Enrich(ctx context.Context, rc *RequestContext) error
}

// Collector produces signals for a request.
type Collector interface {
	Name() string
	Layer() Layer
	Defs() []Def
	Collect(ctx context.Context, rc *RequestContext) ([]Signal, error) // must honor ctx deadline
}

// Phase is the decision phase of a request (architecture 15.1).
type Phase string

// Decision phases.
const (
	PhaseRequest Phase = "request"
	PhaseSensor  Phase = "sensor"
	// PhaseChallenge is PoW / puzzle verification (architecture 16.1).
	PhaseChallenge Phase = "challenge"
	// PhaseBeacon is post-hoc landing-page behaviour scoring; it never changes a redirect (16.1).
	PhaseBeacon Phase = "beacon"
)

// PhasedCollector is an optional interface. Collectors that do not implement
// it run only in PhaseRequest.
type PhasedCollector interface {
	Phases() []Phase
}

// RunsIn reports whether c runs in phase p. An empty p is PhaseRequest;
// collectors without Phases() run only in PhaseRequest.
func RunsIn(c Collector, p Phase) bool {
	if p == "" {
		p = PhaseRequest
	}
	if pc, ok := c.(PhasedCollector); ok {
		for _, x := range pc.Phases() {
			if x == p {
				return true
			}
		}
		return false
	}
	return p == PhaseRequest
}

// InlineCollector is an optional interface. A collector whose Inline method
// returns true performs no I/O (no Redis, no network, no blocking waits): the
// engine runs it synchronously on the calling goroutine, without the
// per-collector timeout, so CPU starvation can never make it time out and fail
// the decision open (T-027b). Collectors that touch Redis or the network must
// not implement it (or return false) and keep the timeout.
type InlineCollector interface {
	Inline() bool
}

// IsInline reports whether c opted into inline (timeout-free) execution.
func IsInline(c Collector) bool {
	ic, ok := c.(InlineCollector)
	return ok && ic.Inline()
}
