package quic

import (
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
)

// Capture limits (architecture 17.1).
const (
	MaxPackets  = 3    // Initial packets inspected per connection
	MaxHelloLen = 4096 // bytes of ClientHello reassembled before giving up
	DefaultTTL  = 30 * time.Second
	DefaultSize = 4096 // connections tracked at once (worst case about 32 MB of partial hellos)
)

// Result is the fingerprint of one QUIC client.
type Result struct {
	JA4Q        string
	QTP         string
	ClientHello []byte // reassembled handshake message; read-only
	ServerName  string
}

type entry struct {
	from     netip.AddrPort
	created  time.Time
	pkts     int
	frags    []Fragment // copies
	size     int
	done     bool // finished or given up
	reported bool // onCapture was called
	res      *Result
}

// Store tracks in-flight and recent client Initials. It is bounded (LRU by
// destination connection ID, TTL), safe for concurrent use and never blocks the
// QUIC handshake: Observe does CPU work only.
type Store struct {
	ttl  time.Duration
	now  func() time.Time
	pool sync.Pool

	mu     sync.Mutex
	byDCID *lru.Cache[string, *entry]
	byAddr map[netip.AddrPort]*entry
	stats  Stats
	budget *budget
	// onCapture, when set, is called (outside the lock) for every completed capture; used by the capture tool.
	onCapture func(netip.AddrPort, *Result)
}

// SetOnCapture registers fn to be called for every completed capture, e.g. to log it
// even when the client's handshake never completes. It must be set before traffic arrives.
func (s *Store) SetOnCapture(fn func(netip.AddrPort, *Result)) { s.onCapture = fn }

// Stats are monotonically increasing capture counters.
type Stats struct {
	Captured, Failed, Evicted uint64
	Limited                   uint64 // new connections not inspected because a per-source or global budget was exhausted
}

// NewStore returns a Store holding at most size connections for ttl each
// (zero values select the defaults).
func NewStore(size int, ttl time.Duration) *Store {
	if size <= 0 {
		size = DefaultSize
	}
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	s := &Store{ttl: ttl, now: time.Now, byAddr: make(map[netip.AddrPort]*entry, size), budget: newBudget()}
	s.pool.New = func() any { b := make([]byte, 2048); return &b }
	s.byDCID, _ = lru.NewWithEvict(size, func(_ string, e *entry) {
		if s.byAddr[e.from] == e {
			delete(s.byAddr, e.from)
		}
		s.stats.Evicted++
	})
	return s
}

// Stats returns a snapshot of the counters.
func (s *Store) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}

// Len returns the number of tracked connections.
func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.byDCID.Len()
}

// Observe inspects one received datagram. It never modifies dg, never panics and
// ignores everything that is not the start of a QUIC v1/v2 client handshake.
func (s *Store) Observe(dg []byte, from netip.AddrPort) {
	defer func() { _ = recover() }() // a parser bug must never take the UDP read loop down
	dcid, _, ok := LongHeaderDCID(dg)
	if !ok {
		return
	}
	key := string(dcid)
	now := s.now()
	s.mu.Lock()
	known := false
	if e, found := s.byDCID.Peek(key); found {
		if now.Sub(e.created) > s.ttl {
			s.byDCID.Remove(key)
		} else if e.done || e.pkts >= MaxPackets {
			s.mu.Unlock()
			return
		} else {
			known = true
		}
	}
	// Only a connection not yet tracked is charged: it is the one that costs a decryption an attacker can repeat for free.
	if !known && !s.budget.allow(from.Addr(), now) {
		s.stats.Limited++
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()

	bp := s.pool.Get().(*[]byte)
	if len(*bp) < len(dg) {
		*bp = make([]byte, len(dg))
	}
	in, err := ParseInitial(dg, *bp)
	if err != nil || len(in.Crypto) == 0 {
		s.pool.Put(bp)
		return
	}
	from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())

	s.mu.Lock()
	e, found := s.byDCID.Get(key)
	if !found {
		e = &entry{from: from, created: now}
		s.byDCID.Add(key, e)
		s.byAddr[from] = e
	}
	if !e.done {
		fresh := false
		for _, f := range in.Crypto {
			if e.has(f) {
				continue // retransmission of data already held
			}
			fresh = true
			if f.Offset+uint64(len(f.Data)) > MaxHelloLen || e.size+len(f.Data) > 2*MaxHelloLen {
				e.done = true
				s.stats.Failed++
				e.frags = nil
				break
			}
			e.frags = append(e.frags, Fragment{Offset: f.Offset, Data: append([]byte(nil), f.Data...)})
			e.size += len(f.Data)
		}
		if fresh {
			e.pkts++
		}
		if !e.done {
			hello, bad := assemble(e.frags)
			switch {
			case bad:
				e.done = true
				s.stats.Failed++
				e.frags = nil
			case hello != nil:
				e.done = true
				e.frags = nil
				ja4q, qtp := Fingerprints(hello)
				if ja4q == "" && qtp == "" {
					s.stats.Failed++
				} else {
					s.stats.Captured++
					e.res = &Result{JA4Q: ja4q, QTP: qtp, ClientHello: hello, ServerName: serverName(hello)}
				}
			case e.pkts >= MaxPackets:
				e.done = true
				e.frags = nil
				s.stats.Failed++
			}
		}
	}
	var done *Result
	if e.res != nil && e.pkts > 0 && !reported(e) {
		done = e.res
		e.reported = true
	}
	s.mu.Unlock()
	s.pool.Put(bp)
	if done != nil && s.onCapture != nil {
		s.onCapture(from, done)
	}
}

func reported(e *entry) bool { return e.reported }

// has reports whether an identical fragment was already stored.
func (e *entry) has(f Fragment) bool {
	for _, g := range e.frags {
		if g.Offset == f.Offset && len(g.Data) == len(f.Data) {
			return true
		}
	}
	return false
}

// assemble returns the complete ClientHello handshake message once the
// contiguous CRYPTO data from offset 0 covers it. hello is nil while more data
// is needed; bad is true when the stream is not a ClientHello or is too large.
func assemble(frags []Fragment) (hello []byte, bad bool) {
	fs := append([]Fragment(nil), frags...)
	sort.Slice(fs, func(i, j int) bool { return fs[i].Offset < fs[j].Offset })
	var out []byte
	for _, f := range fs {
		if f.Offset > uint64(len(out)) {
			break // gap
		}
		if end := f.Offset + uint64(len(f.Data)); end > uint64(len(out)) {
			out = append(out, f.Data[uint64(len(out))-f.Offset:]...)
		}
	}
	if len(out) == 0 {
		return nil, false
	}
	if out[0] != 0x01 {
		return nil, true
	}
	if len(out) < 4 {
		return nil, false
	}
	total := 4 + (int(out[1])<<16 | int(out[2])<<8 | int(out[3]))
	if total > MaxHelloLen {
		return nil, true
	}
	if len(out) < total {
		return nil, false
	}
	return out[:total], false
}

// Lookup returns the capture for the QUIC client at addr, or nil when none is
// available (not captured, expired or evicted).
func (s *Store) Lookup(addr net.Addr) *Result {
	ap, ok := addrPort(addr)
	if !ok {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.byAddr[ap]
	if e == nil || e.res == nil || s.now().Sub(e.created) > s.ttl {
		return nil
	}
	return e.res
}

func addrPort(a net.Addr) (netip.AddrPort, bool) {
	if v, ok := a.(*net.UDPAddr); ok {
		ap := v.AddrPort()
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), ap.IsValid()
	}
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
}
