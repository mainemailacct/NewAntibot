// Command asncheck cross-checks the bundled seed ASN lists (datacenter /
// mobile / residential) against the AS organisation names in DB-IP's
// dbip-asn-lite.mmdb and flags suspicious classifications.
//
//	go run ./decision/ipintel/cmd/asncheck [-data ./data] [-seed decision/ipintel/seed] [-all]
//
// Exit status 1 when anything is flagged (so it can run in CI once data is
// downloaded with scripts/fetch-data.sh).
package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/oschwald/maxminddb-golang/v2"
)

type rec struct {
	N   uint32 `maxminddb:"autonomous_system_number"`
	Org string `maxminddb:"autonomous_system_organization"`
}

var (
	hostingWords = []string{"hosting", "datacenter", "datacentre", "colocation", "vps", "cloud", "server", "servers", "dedicated", "host", "hetzner", "ovh", "digitalocean", "linode", "vultr", "amazon", "microsoft", "choopa", "leaseweb", "contabo", "scaleway", "akamai", "cloudflare", "alibaba", "tencent", "oracle", "m247", "datacamp", "colo", "ionos"}
	mobileWords  = []string{"mobile", "wireless", "cellular", "gsm", "lte", "mobil", "movil"}
)

func tokens(s string) map[string]bool {
	out := map[string]bool{}
	for _, t := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '-' }) {
		out[t] = true
	}
	return out
}

func anyWord(org string, words []string) string {
	toks := tokens(org)
	lower := strings.ToLower(org)
	for _, w := range words {
		if strings.Contains(w, " ") {
			if strings.Contains(lower, w) {
				return w
			}
		} else if toks[w] {
			return w
		}
	}
	return ""
}

func readSeed(path string) (order []uint32, comment map[uint32]string) {
	comment = map[uint32]string{}
	f, err := os.Open(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		c := ""
		if i := strings.IndexByte(line, '#'); i >= 0 {
			c = strings.TrimSpace(line[i+1:])
			line = strings.TrimSpace(line[:i])
		}
		line = strings.TrimPrefix(strings.ToUpper(line), "AS")
		n, err := strconv.ParseUint(line, 10, 32)
		if err != nil {
			continue
		}
		order = append(order, uint32(n))
		comment[uint32(n)] = c
	}
	return
}

func main() {
	data := flag.String("data", "./data", "directory with dbip-asn-lite.mmdb")
	seed := flag.String("seed", "decision/ipintel/seed", "seed directory")
	all := flag.Bool("all", false, "print every seeded ASN, not only flagged ones")
	flag.Parse()
	db, err := maxminddb.Open(filepath.Join(*data, "dbip-asn-lite.mmdb"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "open mmdb (run scripts/fetch-data.sh):", err)
		os.Exit(2)
	}
	defer db.Close()
	orgs := map[uint32]string{}
	for r := range db.Networks() {
		var v rec
		if r.Decode(&v) == nil && v.N != 0 {
			orgs[v.N] = v.Org
		}
	}
	flagged := 0
	for _, class := range []string{"datacenter", "mobile", "residential"} {
		order, comments := readSeed(filepath.Join(*seed, class+"_asns.txt"))
		sort.Slice(order, func(i, j int) bool { return order[i] < order[j] })
		fmt.Printf("== %s (%d ASNs)\n", class, len(order))
		for _, n := range order {
			org, ok := orgs[n]
			var why string
			switch {
			case !ok:
				fmt.Printf("-- AS%-7d seed=%-28q not present in DB-IP lite (no org name to cross-check; kept)\n", n, comments[n])
				continue
			case class == "residential":
				if w := anyWord(org, hostingWords); w != "" {
					why = "residential seed but org name says hosting/cloud (" + w + ")"
				} else if w := anyWord(org, mobileWords); w != "" {
					why = "residential seed but org name looks mobile (" + w + ")"
				}
			case class == "mobile":
				if w := anyWord(org, hostingWords); w != "" {
					why = "mobile seed but org name says hosting/cloud (" + w + ")"
				}
			case class == "datacenter":
				if w := anyWord(org, mobileWords); w != "" {
					why = "datacenter seed but org name looks mobile/ISP (" + w + ")"
				}
			}
			if why != "" {
				flagged++
			}
			if why != "" || *all {
				mark := "  "
				if why != "" {
					mark = "!!"
				}
				fmt.Printf("%s AS%-7d seed=%-28q dbip=%-45q %s\n", mark, n, comments[n], org, why)
			}
		}
	}
	fmt.Printf("flagged: %d\n", flagged)
	if flagged > 0 {
		os.Exit(1)
	}
}
