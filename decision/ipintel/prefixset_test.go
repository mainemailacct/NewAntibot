package ipintel

import (
	"net/netip"
	"testing"
)

func buildSet(prefixes ...string) *PrefixSet {
	var b PrefixSetBuilder
	for _, p := range prefixes {
		b.Add(netip.MustParsePrefix(p))
	}
	return b.Build()
}

func TestPrefixSetContains(t *testing.T) {
	s := buildSet("10.0.0.0/8", "192.168.1.0/24", "192.168.2.0/24", "1.2.3.4/32", "8.8.8.0/24",
		"2001:db8::/32", "2001:db8:1::/48", "fe80::/10", "2606:4700::1/128", "::ffff:9.9.9.0/120")
	cases := []struct {
		ip   string
		want bool
	}{
		{"10.1.2.3", true}, {"11.0.0.0", false}, {"9.255.255.255", false},
		{"192.168.1.255", true}, {"192.168.2.0", true}, {"192.168.3.0", false}, {"192.168.0.255", false},
		{"1.2.3.4", true}, {"1.2.3.5", false}, {"1.2.3.3", false},
		{"8.8.8.8", true}, {"8.8.9.0", false},
		{"2001:db8::1", true}, {"2001:db8:1::5", true}, {"2001:db9::", false}, {"2001:db7:ffff::", false},
		{"fe80::1", true}, {"fec0::1", false},
		{"2606:4700::1", true}, {"2606:4700::2", false},
		{"::ffff:10.9.9.9", true}, // v4-mapped lookup hits v4 set
		{"9.9.9.200", true},       // v4-mapped prefix was unmapped on insert
		{"9.9.10.1", false},
	}
	for _, c := range cases {
		if got := s.Contains(netip.MustParseAddr(c.ip)); got != c.want {
			t.Errorf("Contains(%s) = %v, want %v", c.ip, got, c.want)
		}
	}
}

func TestPrefixSetMergeAndEdges(t *testing.T) {
	s := buildSet("10.0.0.0/25", "10.0.0.128/25", "10.0.0.0/24", "0.0.0.0/32", "255.255.255.255/32")
	if s.Len() != 3 {
		t.Fatalf("expected adjacent/overlapping ranges merged to 3, got %d", s.Len())
	}
	for _, ip := range []string{"0.0.0.0", "255.255.255.255", "10.0.0.77", "10.0.0.200"} {
		if !s.Contains(netip.MustParseAddr(ip)) {
			t.Errorf("%s should be contained", ip)
		}
	}
	all := buildSet("0.0.0.0/0", "::/0")
	if !all.Contains(netip.MustParseAddr("203.0.113.1")) || !all.Contains(netip.MustParseAddr("2001:db8::1")) {
		t.Error("/0 must match everything")
	}
	var nilSet *PrefixSet
	if nilSet.Contains(netip.MustParseAddr("1.1.1.1")) || nilSet.Len() != 0 {
		t.Error("nil set must be empty")
	}
	if s.Contains(netip.Addr{}) {
		t.Error("invalid addr must not match")
	}
}
