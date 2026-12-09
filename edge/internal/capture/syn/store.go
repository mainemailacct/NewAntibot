package syn

import (
	"net/netip"
	"sync"
)

// maxRaw bounds the stored header bytes (IPv6 40 + extension headers + TCP
// up to 60). Longer headers are not stored.
const maxRaw = 128

type entry struct {
	key     netip.AddrPort
	at      int64 // unix nanos
	n       uint8
	used    bool
	trusted bool
	raw     [maxRaw]byte
}

// store is a bounded ring of recent SYNs indexed by (srcIP, srcPort).
// Memory is fixed at capacity*sizeof(entry); the oldest slot is reused first.
type store struct {
	mu    sync.RWMutex
	ttl   int64
	slots []entry
	idx   map[netip.AddrPort]int
	head  int
}

func newStore(capacity int, ttlNanos int64) *store {
	return &store{
		ttl:   ttlNanos,
		slots: make([]entry, capacity),
		idx:   make(map[netip.AddrPort]int, capacity),
	}
}

// put records raw for key. Returns false if raw is too long to store.
func (s *store) put(key netip.AddrPort, raw []byte, trusted bool, now int64) bool {
	if len(raw) > maxRaw {
		return false
	}
	s.mu.Lock()
	slot, ok := s.idx[key]
	if !ok {
		slot = s.head
		s.head = (s.head + 1) % len(s.slots)
		if old := &s.slots[slot]; old.used {
			delete(s.idx, old.key)
		}
		s.idx[key] = slot
	}
	e := &s.slots[slot]
	e.key, e.at, e.used, e.trusted = key, now, true, trusted
	e.n = uint8(copy(e.raw[:], raw))
	s.mu.Unlock()
	return true
}

// get returns a copy of the stored SYN bytes when present and not expired.
func (s *store) get(key netip.AddrPort, now int64) (raw []byte, trusted, ok bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	slot, found := s.idx[key]
	if !found {
		return nil, false, false
	}
	e := &s.slots[slot]
	if !e.used || now-e.at > s.ttl {
		return nil, false, false
	}
	out := make([]byte, e.n)
	copy(out, e.raw[:e.n])
	return out, e.trusted, true
}

// sweep drops expired entries (frees index memory; optional housekeeping).
func (s *store) sweep(now int64) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, slot := range s.idx {
		if e := &s.slots[slot]; now-e.at > s.ttl {
			e.used = false
			delete(s.idx, k)
			n++
		}
	}
	return n
}

func (s *store) len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.idx)
}
