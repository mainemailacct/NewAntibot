package ipintel

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
)

// FeedFormat selects the parser for a feed body.
type FeedFormat string

const (
	// FormatText: one IP or CIDR per line; '#' and ';' comments; "ip:port"
	// and Spamhaus "cidr ; SBLnnn" lines are accepted; NDJSON {"cidr":...}
	// (Spamhaus DROP v2) lines are accepted too.
	FormatText FeedFormat = "text"
	// FormatPrefixesJSON: {"prefixes":[{"ipv4Prefix"|"ipv6Prefix"|"ip_prefix"|"ipv6_prefix":...}]}
	// as used by Googlebot, Bingbot, Applebot and GCP cloud.json.
	FormatPrefixesJSON FeedFormat = "prefixes_json"
	// FormatAWS: AWS ip-ranges.json (prefixes[].ip_prefix, ipv6_prefixes[].ipv6_prefix).
	FormatAWS FeedFormat = "aws"
	// FormatOracle: Oracle public_ip_ranges.json (regions[].cidrs[].cidr).
	FormatOracle FeedFormat = "oracle"
	// FormatGeofeed: RFC 8805 CSV "prefix,country,region,city,postal".
	FormatGeofeed FeedFormat = "geofeed"
)

// FeedKind says what a feed's prefixes mean.
type FeedKind string

const (
	KindTor   FeedKind = "tor"
	KindBad   FeedKind = "bad"
	KindProxy FeedKind = "proxy"
	KindCloud FeedKind = "cloud"
	KindAgent FeedKind = "agent"
)

// Feed describes one downloadable list.
type Feed struct {
	Name   string
	URL    string
	Format FeedFormat
	Kind   FeedKind
}

// Ext returns the cache file extension for the feed.
func (f Feed) Ext() string {
	switch f.Format {
	case FormatText, FormatGeofeed:
		return ".txt"
	}
	return ".json"
}

// Feeds is the default feed catalogue. All are public, keyless sources.
var Feeds = []Feed{
	{"tor_exits", "https://check.torproject.org/torbulkexitlist", FormatText, KindTor},
	{"firehol_level1", "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset", FormatText, KindBad},
	{"spamhaus_drop_v4", "https://www.spamhaus.org/drop/drop_v4.json", FormatText, KindBad},
	{"spamhaus_drop_v6", "https://www.spamhaus.org/drop/drop_v6.json", FormatText, KindBad},
	{"open_proxies", "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/all.txt", FormatText, KindProxy},
	{"aws", "https://ip-ranges.amazonaws.com/ip-ranges.json", FormatAWS, KindCloud},
	{"gcp", "https://www.gstatic.com/ipranges/cloud.json", FormatPrefixesJSON, KindCloud},
	{"oracle", "https://docs.oracle.com/iaas/tools/public_ip_ranges.json", FormatOracle, KindCloud},
	{"digitalocean", "https://digitalocean.com/geo/google.csv", FormatGeofeed, KindCloud},
	{"cloudflare_v4", "https://www.cloudflare.com/ips-v4", FormatText, KindCloud},
	{"cloudflare_v6", "https://www.cloudflare.com/ips-v6", FormatText, KindCloud},
	{"googlebot", "https://developers.google.com/static/search/apis/ipranges/googlebot.json", FormatPrefixesJSON, KindAgent},
	{"google_special", "https://developers.google.com/static/search/apis/ipranges/special-crawlers.json", FormatPrefixesJSON, KindAgent},
	{"google_fetchers", "https://developers.google.com/static/search/apis/ipranges/user-triggered-fetchers.json", FormatPrefixesJSON, KindAgent},
	{"bingbot", "https://www.bing.com/toolbox/bingbot.json", FormatPrefixesJSON, KindAgent},
	{"applebot", "https://search.developer.apple.com/applebot.json", FormatPrefixesJSON, KindAgent},
}

// maxFeedBytes bounds a downloaded feed body.
const maxFeedBytes = 64 << 20

// ParseFeed parses body according to format and returns its prefixes. Lines
// or entries that fail to parse are skipped; an error is returned only when
// the document is structurally invalid or yields nothing from a non-empty body.
func ParseFeed(format FeedFormat, body []byte) ([]netip.Prefix, error) {
	switch format {
	case FormatText:
		return parseText(body), nil
	case FormatGeofeed:
		return parseGeofeed(body), nil
	case FormatPrefixesJSON:
		var doc struct {
			Prefixes []struct {
				V4  string `json:"ipv4Prefix"`
				V6  string `json:"ipv6Prefix"`
				IP4 string `json:"ip_prefix"`
				IP6 string `json:"ipv6_prefix"`
			} `json:"prefixes"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			return nil, fmt.Errorf("prefixes json: %w", err)
		}
		out := make([]netip.Prefix, 0, len(doc.Prefixes))
		for _, p := range doc.Prefixes {
			for _, s := range [...]string{p.V4, p.V6, p.IP4, p.IP6} {
				if s != "" {
					out = appendPrefix(out, s)
				}
			}
		}
		return out, nil
	case FormatAWS:
		var doc struct {
			Prefixes []struct {
				IP string `json:"ip_prefix"`
			} `json:"prefixes"`
			V6 []struct {
				IP string `json:"ipv6_prefix"`
			} `json:"ipv6_prefixes"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			return nil, fmt.Errorf("aws json: %w", err)
		}
		out := make([]netip.Prefix, 0, len(doc.Prefixes)+len(doc.V6))
		for _, p := range doc.Prefixes {
			out = appendPrefix(out, p.IP)
		}
		for _, p := range doc.V6 {
			out = appendPrefix(out, p.IP)
		}
		return out, nil
	case FormatOracle:
		var doc struct {
			Regions []struct {
				Cidrs []struct {
					Cidr string `json:"cidr"`
				} `json:"cidrs"`
			} `json:"regions"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			return nil, fmt.Errorf("oracle json: %w", err)
		}
		var out []netip.Prefix
		for _, r := range doc.Regions {
			for _, c := range r.Cidrs {
				out = appendPrefix(out, c.Cidr)
			}
		}
		return out, nil
	}
	return nil, fmt.Errorf("unknown feed format %q", format)
}

func appendPrefix(out []netip.Prefix, s string) []netip.Prefix {
	if p, ok := parsePrefixOrAddr(s); ok {
		out = append(out, p)
	}
	return out
}

// parsePrefixOrAddr accepts "a.b.c.d", "a.b.c.d/n", "a.b.c.d:port", IPv6 forms.
func parsePrefixOrAddr(s string) (netip.Prefix, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Prefix{}, false
	}
	if strings.IndexByte(s, '/') >= 0 {
		p, err := netip.ParsePrefix(s)
		return p, err == nil
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()), true
	}
	if ap, err := netip.ParseAddrPort(s); err == nil { // 1.2.3.4:8080 / [::1]:80
		a := ap.Addr().Unmap()
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}

func parseText(body []byte) []netip.Prefix {
	var out []netip.Prefix
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '{' { // NDJSON, e.g. Spamhaus DROP v2
			var rec struct {
				Cidr string `json:"cidr"`
			}
			if json.Unmarshal([]byte(line), &rec) == nil && rec.Cidr != "" {
				out = appendPrefix(out, rec.Cidr)
			}
			continue
		}
		if i := strings.IndexAny(line, " \t;#,"); i >= 0 {
			line = line[:i]
		}
		if j := strings.Index(line, "://"); j >= 0 { // proxy lists: socks5://1.2.3.4:1080
			line = line[j+3:]
		}
		out = appendPrefix(out, line)
	}
	return out
}

func parseGeofeed(body []byte) []netip.Prefix {
	var out []netip.Prefix
	sc := bufio.NewScanner(bytes.NewReader(body))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		if i := strings.IndexByte(line, ','); i >= 0 {
			line = line[:i]
		}
		if strings.IndexByte(line, '/') >= 0 {
			out = appendPrefix(out, line)
		}
	}
	return out
}
