package ipintel

import (
	"bufio"
	"bytes"
	_ "embed"
	"encoding/json"
	"net/netip"
	"strconv"
	"strings"
)

//go:embed seed/datacenter_asns.txt
var seedDatacenterASNs []byte

//go:embed seed/mobile_asns.txt
var seedMobileASNs []byte

//go:embed seed/residential_asns.txt
var seedResidentialASNs []byte

//go:embed seed/agents.json
var seedAgentsJSON []byte

// parseASNList parses "ASN # comment" lines into a set.
func parseASNList(data []byte) map[uint32]struct{} {
	out := make(map[uint32]struct{})
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		line = strings.TrimPrefix(strings.ToUpper(line), "AS")
		if line == "" {
			continue
		}
		n, err := strconv.ParseUint(line, 10, 32)
		if err != nil {
			continue
		}
		out[uint32(n)] = struct{}{}
	}
	return out
}

type seedAgent struct {
	Ranges []string `json:"ranges"`
}

// seedAgentRanges returns the embedded per-agent range snapshot.
func seedAgentRanges() map[string][]netip.Prefix {
	var raw map[string]seedAgent
	if err := json.Unmarshal(seedAgentsJSON, &raw); err != nil {
		return nil
	}
	out := make(map[string][]netip.Prefix, len(raw))
	for name, a := range raw {
		for _, s := range a.Ranges {
			if p, err := netip.ParsePrefix(s); err == nil {
				out[name] = append(out[name], p)
			}
		}
	}
	return out
}

// SeedCounts returns the number of bundled datacenter, mobile and residential
// seed ASNs (exposed for tests and diagnostics).
func SeedCounts() (datacenter, mobile, residential int) {
	return len(parseASNList(seedDatacenterASNs)), len(parseASNList(seedMobileASNs)), len(parseASNList(seedResidentialASNs))
}
