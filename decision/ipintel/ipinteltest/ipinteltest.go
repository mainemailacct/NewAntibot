// Package ipinteltest builds offline fixtures (mmdb files generated with
// mmdbwriter, feed files from testdata/) so that unit tests in ipintel,
// enrich and l1ip never touch the network.
package ipinteltest

import (
	"embed"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"
)

//go:embed testdata/*
var testdata embed.FS

// Fixture IPs / networks present in the generated databases.
const (
	AWSIP          = "52.1.2.3"      // AS16509 Amazon, US          -> datacenter (ASN)
	GoogleIP       = "66.249.64.10"  // AS15169 Google, US          -> Googlebot seed range
	GoogleIPv6     = "2a00:1450::1"  // AS15169 Google, IE
	SwisscomIP     = "85.1.2.3"      // AS3303 Swisscom, CH         -> residential (ASN)
	SwisscomIPv6   = "2a02:1200::7"  // AS3303, CH
	TMobileIP      = "37.1.2.3"      // AS21928 T-Mobile US, US     -> mobile (ASN)
	NameHostingIP  = "203.0.113.9"   // AS64500 Example Hosting GmbH -> name heuristic: hosting
	NameBroadbndIP = "198.51.100.7"  // AS64501 Acme Broadband Ltd   -> name heuristic: residential
	NameMobileIP   = "192.0.2.77"    // AS64502 Zeta Mobile Ltd      -> name heuristic: mobile
	UnknownASNIP   = "100.0.0.1"     // AS64503 Plain Org            -> unknown
	MetaIP         = "31.13.66.5"    // AS32934 Meta                 -> facebook crawler (ASN)
	TorIP          = "185.220.101.1" // (no ASN record)
	BadIP          = "45.143.201.9"  // FireHOL fixture
	SpamhausIP     = "5.188.10.20"   // Spamhaus fixture
	ProxyIP        = "138.201.2.3"   // open proxy fixture
	CloudRangeIP   = "3.5.1.1"       // AWS feed range, no ASN record
	GCPRangeIP     = "34.100.1.1"    // GCP feed range
	CityIP         = "85.1.2.3"      // same as Swisscom; city DB gives Zurich
	GooglebotFeed  = "192.178.5.9"   // only in googlebot.json (not in the seed)
	BingRangeIP    = "40.77.189.1"   // bingbot.json
	PrivateIP      = "192.168.1.10"
	CGNATIP        = "100.64.1.1"
	LinkLocalIPv6  = "fe80::1"
	ULAIPv6        = "fd12:3456::1"
	LoopbackIPv4   = "127.0.0.1"
	AppleBotIP     = "17.58.98.5"
	DuckDuckBotIP  = "20.191.45.212"
	UnlistedAWSIP2 = "54.200.1.1" // AWS-hosted IP without any data (used by spoof tests)
)

func asnRec(n uint32, org string) mmdbtype.Map {
	return mmdbtype.Map{
		"autonomous_system_number":       mmdbtype.Uint32(n),
		"autonomous_system_organization": mmdbtype.String(org),
	}
}

func countryRec(cc string) mmdbtype.Map {
	return mmdbtype.Map{"country": mmdbtype.Map{"iso_code": mmdbtype.String(cc)}}
}

func cityRec(cc, city, region, tz string) mmdbtype.Map {
	m := countryRec(cc)
	m["city"] = mmdbtype.Map{"names": mmdbtype.Map{"en": mmdbtype.String(city)}}
	m["subdivisions"] = mmdbtype.Slice{mmdbtype.Map{"names": mmdbtype.Map{"en": mmdbtype.String(region)}}}
	if tz != "" {
		m["location"] = mmdbtype.Map{"time_zone": mmdbtype.String(tz)}
	}
	return m
}

type entry struct {
	cidr string
	asn  mmdbtype.Map
	cc   string
	city mmdbtype.Map
}

var entries = []entry{
	{"52.1.0.0/16", asnRec(16509, "Amazon.com, Inc."), "US", cityRec("US", "Ashburn", "Virginia", "America/New_York")},
	{"66.249.64.0/24", asnRec(15169, "Google LLC"), "US", cityRec("US", "Mountain View", "California", "America/Los_Angeles")},
	{"2a00:1450::/32", asnRec(15169, "Google LLC"), "IE", cityRec("IE", "Dublin", "Leinster", "Europe/Dublin")},
	{"85.1.0.0/16", asnRec(3303, "Swisscom (Schweiz) AG"), "CH", cityRec("CH", "Zurich", "Zurich", "Europe/Zurich")},
	{"2a02:1200::/32", asnRec(3303, "Swisscom (Schweiz) AG"), "CH", cityRec("CH", "Bern", "Bern", "Europe/Zurich")},
	{"37.1.0.0/16", asnRec(21928, "T-Mobile USA, Inc."), "US", cityRec("US", "Bellevue", "Washington", "America/Los_Angeles")},
	{"203.0.113.0/24", asnRec(64500, "Example Hosting GmbH"), "DE", cityRec("DE", "Frankfurt", "Hesse", "Europe/Berlin")},
	{"198.51.100.0/24", asnRec(64501, "Acme Broadband Ltd"), "GB", cityRec("GB", "London", "England", "Europe/London")},
	{"192.0.2.0/24", asnRec(64502, "Zeta Mobile Ltd"), "FR", cityRec("FR", "Paris", "Ile-de-France", "Europe/Paris")},
	{"100.0.0.0/24", asnRec(64503, "Plain Org"), "NL", cityRec("NL", "Amsterdam", "North Holland", "Europe/Amsterdam")},
	{"31.13.64.0/18", asnRec(32934, "Meta Platforms Ireland Limited"), "IE", cityRec("IE", "Dublin", "Leinster", "Europe/Dublin")},
}

// WriteDBs writes dbip-asn-lite.mmdb and dbip-country-lite.mmdb (and, when
// city is true, also dbip-city-lite.mmdb) into dir.
func WriteDBs(tb testing.TB, dir string, city bool) {
	tb.Helper()
	write := func(name, dbType string, rec func(entry) mmdbtype.Map) {
		w, err := mmdbwriter.New(mmdbwriter.Options{
			DatabaseType: dbType, RecordSize: 28, IPVersion: 6, IncludeReservedNetworks: true,
			DisableIPv4Aliasing: false,
		})
		if err != nil {
			tb.Fatal(err)
		}
		for _, e := range entries {
			_, n, err := net.ParseCIDR(e.cidr)
			if err != nil {
				tb.Fatal(err)
			}
			if err := w.Insert(n, rec(e)); err != nil {
				tb.Fatalf("insert %s: %v", e.cidr, err)
			}
		}
		f, err := os.Create(filepath.Join(dir, name))
		if err != nil {
			tb.Fatal(err)
		}
		defer f.Close()
		if _, err := w.WriteTo(f); err != nil {
			tb.Fatal(err)
		}
	}
	write("dbip-asn-lite.mmdb", "DBIP-ASN-Lite (compat=GeoLite2-ASN)", func(e entry) mmdbtype.Map { return e.asn })
	write("dbip-country-lite.mmdb", "DBIP-Country-Lite", func(e entry) mmdbtype.Map { return countryRec(e.cc) })
	if city {
		write("dbip-city-lite.mmdb", "DBIP-City-Lite", func(e entry) mmdbtype.Map { return e.city })
	}
}

// FeedFile maps a feed name (see ipintel.Feeds) to its testdata file name and
// the cache file name the loader expects.
var feedFiles = map[string][2]string{
	"tor_exits":        {"tor_exits.txt", "tor_exits.txt"},
	"firehol_level1":   {"firehol_level1.txt", "firehol_level1.txt"},
	"spamhaus_drop_v4": {"spamhaus_drop_v4.json", "spamhaus_drop_v4.txt"},
	"spamhaus_drop_v6": {"spamhaus_drop_v6.txt", "spamhaus_drop_v6.txt"},
	"open_proxies":     {"open_proxies.txt", "open_proxies.txt"},
	"aws":              {"aws.json", "aws.json"},
	"gcp":              {"gcp.json", "gcp.json"},
	"oracle":           {"oracle.json", "oracle.json"},
	"digitalocean":     {"digitalocean.txt", "digitalocean.txt"},
	"cloudflare_v4":    {"cloudflare_v4.txt", "cloudflare_v4.txt"},
	"cloudflare_v6":    {"cloudflare_v6.txt", "cloudflare_v6.txt"},
	"googlebot":        {"googlebot.json", "googlebot.json"},
	"google_special":   {"google_special.json", "google_special.json"},
	"google_fetchers":  {"google_fetchers.json", "google_fetchers.json"},
	"bingbot":          {"bingbot.json", "bingbot.json"},
	"applebot":         {"applebot.json", "applebot.json"},
}

// FeedBody returns the fixture body of the named feed.
func FeedBody(tb testing.TB, name string) []byte {
	tb.Helper()
	f, ok := feedFiles[name]
	if !ok {
		tb.Fatalf("unknown feed fixture %q", name)
	}
	b, err := testdata.ReadFile("testdata/" + f[0])
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

// FeedNames lists all fixture feed names.
func FeedNames() []string {
	out := make([]string, 0, len(feedFiles))
	for n := range feedFiles {
		out = append(out, n)
	}
	return out
}

// WriteFeeds installs every fixture feed into dir/feeds using the cache file
// naming of ipintel (<name>.txt|.json).
func WriteFeeds(tb testing.TB, dir string) {
	tb.Helper()
	fd := filepath.Join(dir, "feeds")
	if err := os.MkdirAll(fd, 0o755); err != nil {
		tb.Fatal(err)
	}
	for name, f := range feedFiles {
		if err := os.WriteFile(filepath.Join(fd, f[1]), FeedBody(tb, name), 0o644); err != nil {
			tb.Fatal(err)
		}
	}
}
