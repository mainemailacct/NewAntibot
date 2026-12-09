package ipintel

import (
	"net/netip"
	"sort"
)

type range4 struct{ lo, hi uint32 }
type u128 struct{ hi, lo uint64 }
type range6 struct{ lo, hi u128 }

func (a u128) less(b u128) bool { return a.hi < b.hi || (a.hi == b.hi && a.lo < b.lo) }

// PrefixSet is an immutable set of IP prefixes stored as sorted, merged
// ranges. Contains is a binary search: allocation-free and O(log n).
type PrefixSet struct {
	v4 []range4
	v6 []range6
}

// PrefixSetBuilder accumulates prefixes before freezing them into a PrefixSet.
type PrefixSetBuilder struct {
	v4 []range4
	v6 []range6
}

// Add inserts a prefix (IPv4-mapped IPv6 prefixes are unmapped).
func (b *PrefixSetBuilder) Add(p netip.Prefix) {
	if !p.IsValid() {
		return
	}
	a := p.Addr()
	bits := p.Bits()
	if a.Is4In6() && bits >= 96 {
		a = a.Unmap()
		bits -= 96
	}
	p = netip.PrefixFrom(a, bits).Masked()
	if a.Is4() {
		lo := v4num(p.Addr())
		var hi uint32
		if bits == 0 {
			hi = ^uint32(0)
		} else {
			hi = lo | (^uint32(0) >> uint(bits))
		}
		b.v4 = append(b.v4, range4{lo, hi})
		return
	}
	lo := v6num(p.Addr())
	hi := lo
	switch {
	case bits == 0:
		hi = u128{^uint64(0), ^uint64(0)}
	case bits < 64:
		hi = u128{lo.hi | (^uint64(0) >> uint(bits)), ^uint64(0)}
	case bits == 64:
		hi = u128{lo.hi, ^uint64(0)}
	case bits < 128:
		hi = u128{lo.hi, lo.lo | (^uint64(0) >> uint(bits-64))}
	}
	b.v6 = append(b.v6, range6{lo, hi})
}

// AddAddr inserts a single address as a host prefix.
func (b *PrefixSetBuilder) AddAddr(a netip.Addr) {
	if a.IsValid() {
		a = a.Unmap()
		b.Add(netip.PrefixFrom(a, a.BitLen()))
	}
}

// Len returns the number of ranges added so far (before merging).
func (b *PrefixSetBuilder) Len() int { return len(b.v4) + len(b.v6) }

// Build freezes the builder into an immutable set.
func (b *PrefixSetBuilder) Build() *PrefixSet {
	s := &PrefixSet{}
	sort.Slice(b.v4, func(i, j int) bool { return b.v4[i].lo < b.v4[j].lo })
	for _, r := range b.v4 {
		n := len(s.v4)
		if n > 0 && (r.lo <= s.v4[n-1].hi || r.lo-1 == s.v4[n-1].hi) {
			if r.hi > s.v4[n-1].hi {
				s.v4[n-1].hi = r.hi
			}
			continue
		}
		s.v4 = append(s.v4, r)
	}
	sort.Slice(b.v6, func(i, j int) bool { return b.v6[i].lo.less(b.v6[j].lo) })
	for _, r := range b.v6 {
		n := len(s.v6)
		if n > 0 && !s.v6[n-1].hi.less(r.lo) {
			if s.v6[n-1].hi.less(r.hi) {
				s.v6[n-1].hi = r.hi
			}
			continue
		}
		s.v6 = append(s.v6, r)
	}
	return s
}

// Len returns the number of merged ranges.
func (s *PrefixSet) Len() int {
	if s == nil {
		return 0
	}
	return len(s.v4) + len(s.v6)
}

// Contains reports whether ip falls in any prefix. A nil set is empty.
func (s *PrefixSet) Contains(ip netip.Addr) bool {
	if s == nil || !ip.IsValid() {
		return false
	}
	if ip.Is4() || ip.Is4In6() {
		if len(s.v4) == 0 {
			return false
		}
		n := v4num(ip.Unmap())
		rs := s.v4
		lo, hi := 0, len(rs)
		for lo < hi {
			m := int(uint(lo+hi) >> 1)
			if rs[m].lo <= n {
				lo = m + 1
			} else {
				hi = m
			}
		}
		return lo > 0 && n <= rs[lo-1].hi
	}
	if len(s.v6) == 0 {
		return false
	}
	n := v6num(ip)
	rs := s.v6
	lo, hi := 0, len(rs)
	for lo < hi {
		m := int(uint(lo+hi) >> 1)
		if !n.less(rs[m].lo) {
			lo = m + 1
		} else {
			hi = m
		}
	}
	return lo > 0 && !rs[lo-1].hi.less(n)
}

func v4num(a netip.Addr) uint32 {
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func v6num(a netip.Addr) u128 {
	b := a.As16()
	var r u128
	for i := 0; i < 8; i++ {
		r.hi = r.hi<<8 | uint64(b[i])
		r.lo = r.lo<<8 | uint64(b[8+i])
	}
	return r
}
