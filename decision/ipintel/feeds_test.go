package ipintel_test

import (
	"net/netip"
	"testing"

	"antibot/decision/ipintel"
	"antibot/decision/ipintel/ipinteltest"
)

func TestParseFeedFixtures(t *testing.T) {
	cases := []struct {
		feed    string
		want    int      // number of prefixes
		contain []string // prefixes that must appear
	}{
		{"tor_exits", 3, []string{"185.220.101.1/32", "2001:db8:dead::1/128"}},
		{"firehol_level1", 3, []string{"45.143.200.0/22", "10.0.0.0/8", "1.2.3.4/32"}},
		{"spamhaus_drop_v4", 2, []string{"5.188.10.0/23", "5.188.20.0/24"}},
		{"spamhaus_drop_v6", 1, []string{"2a00:dead::/32"}},
		{"open_proxies", 4, []string{"138.201.2.3/32", "138.201.2.4/32", "138.201.2.5/32", "2001:db8:beef::1/128"}},
		{"aws", 3, []string{"3.5.0.0/16", "52.95.0.0/16", "2600:1f00::/24"}},
		{"gcp", 2, []string{"34.64.0.0/10", "2600:1900::/28"}},
		{"oracle", 2, []string{"129.146.0.0/16", "129.147.0.0/16"}},
		{"digitalocean", 2, []string{"104.131.0.0/16", "2604:a880::/32"}},
		{"cloudflare_v4", 1, []string{"104.16.0.0/13"}},
		{"cloudflare_v6", 1, []string{"2606:4700::/32"}},
		{"googlebot", 2, []string{"2001:4860:4801:10::/64", "192.178.5.0/27"}},
		{"google_special", 1, []string{"64.233.172.0/24"}},
		{"google_fetchers", 1, []string{"142.250.32.0/24"}},
		{"bingbot", 1, []string{"40.77.188.0/22"}},
		{"applebot", 2, []string{"17.58.98.0/24", "2620:149:a::/48"}},
	}
	byName := map[string]ipintel.Feed{}
	for _, f := range ipintel.Feeds {
		byName[f.Name] = f
	}
	if len(cases) != len(byName) {
		t.Fatalf("every default feed needs a fixture case: %d cases vs %d feeds", len(cases), len(byName))
	}
	for _, c := range cases {
		f, ok := byName[c.feed]
		if !ok {
			t.Fatalf("feed %s not in catalogue", c.feed)
		}
		got, err := ipintel.ParseFeed(f.Format, ipinteltest.FeedBody(t, c.feed))
		if err != nil {
			t.Errorf("%s: %v", c.feed, err)
			continue
		}
		if len(got) != c.want {
			t.Errorf("%s: parsed %d prefixes, want %d: %v", c.feed, len(got), c.want, got)
		}
		set := map[netip.Prefix]bool{}
		for _, p := range got {
			set[p] = true
		}
		for _, w := range c.contain {
			if !set[netip.MustParsePrefix(w)] {
				t.Errorf("%s: missing %s in %v", c.feed, w, got)
			}
		}
	}
}

func TestParseFeedErrors(t *testing.T) {
	for _, f := range []ipintel.FeedFormat{ipintel.FormatAWS, ipintel.FormatOracle, ipintel.FormatPrefixesJSON} {
		if _, err := ipintel.ParseFeed(f, []byte("<html>not json</html>")); err == nil {
			t.Errorf("%s: expected error for non-JSON body", f)
		}
	}
	if _, err := ipintel.ParseFeed("nope", nil); err == nil {
		t.Error("unknown format must error")
	}
	ps, err := ipintel.ParseFeed(ipintel.FormatText, []byte("<html>\nnot an ip\n"))
	if err != nil || len(ps) != 0 {
		t.Errorf("garbage text: %v %v", ps, err)
	}
}
