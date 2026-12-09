package ipintel

import "strings"

// Agent describes a well-known crawler / link-preview bot family and how its
// traffic can be verified.
type Agent struct {
	// Name is the stable identifier (e.g. "googlebot").
	Name string
	// UATokens are case-insensitive substrings of the User-Agent that claim
	// this agent.
	UATokens []string
	// Feeds are the names of range feeds (see Feeds) holding published ranges.
	Feeds []string
	// ASNs are owner ASNs that exclusively host this agent (never set for
	// agents whose owner also rents out cloud capacity, e.g. Google/Microsoft).
	ASNs []uint32
	// RDNSSuffixes enables forward-confirmed reverse DNS verification: the PTR
	// name must end with one of these (dot-prefixed matching) suffixes.
	RDNSSuffixes []string
	// StrictMiss is true when our data for this agent is complete enough that
	// an IP outside it is provably not the agent (-> l1.agent.claimed_unverified).
	// When false a miss is reported as "unknown" and never vetoes.
	StrictMiss bool
}

// Agents is the built-in table of verifiable agents.
var Agents = []Agent{
	{
		Name: "googlebot",
		UATokens: []string{"googlebot", "google-inspectiontool", "googleother", "adsbot-google", "mediapartners-google",
			"apis-google", "storebot-google", "google-read-aloud", "feedfetcher-google", "google-extended", "google-site-verification",
			// Safe Browsing / Transparency report fetchers: verified against Google's own ranges.
			"google-safety", "google-safebrowsing", "safebrowsing"},
		Feeds:        []string{"googlebot", "google_special", "google_fetchers"},
		RDNSSuffixes: []string{"googlebot.com", "google.com", "googleusercontent.com"},
		StrictMiss:   true,
	},
	{
		Name:         "bingbot",
		UATokens:     []string{"bingbot", "bingpreview", "adidxbot", "msnbot"},
		Feeds:        []string{"bingbot"},
		RDNSSuffixes: []string{"search.msn.com"},
		StrictMiss:   true,
	},
	{
		Name:         "applebot",
		UATokens:     []string{"applebot"},
		Feeds:        []string{"applebot"},
		RDNSSuffixes: []string{"applebot.apple.com"},
		StrictMiss:   true,
	},
	{
		// DuckDuckGo publishes no machine-readable list; our snapshot is small.
		Name:       "duckduckbot",
		UATokens:   []string{"duckduckbot", "duckduckgo-favicons-bot"},
		StrictMiss: false,
	},
	{
		Name:       "meta",
		UATokens:   []string{"facebookexternalhit", "facebot", "meta-externalagent", "meta-externalfetcher", "whatsapp"},
		ASNs:       []uint32{32934},
		StrictMiss: true,
	},
	{
		Name:       "twitter",
		UATokens:   []string{"twitterbot"},
		ASNs:       []uint32{13414},
		StrictMiss: true,
	},
	{
		Name:       "linkedin",
		UATokens:   []string{"linkedinbot"},
		ASNs:       []uint32{14413},
		StrictMiss: true,
	},
	{
		Name:       "telegram",
		UATokens:   []string{"telegrambot"},
		ASNs:       []uint32{62041, 59930, 44907, 211157, 62014},
		StrictMiss: true,
	},
}

var agentByName = func() map[string]*Agent {
	m := make(map[string]*Agent, len(Agents))
	for i := range Agents {
		m[Agents[i].Name] = &Agents[i]
	}
	return m
}()

// DetectAgent returns the name of the agent the User-Agent claims to be, or "".
// The check is a handful of case-insensitive substring searches.
func DetectAgent(ua string) string {
	if ua == "" {
		return ""
	}
	// Cheap pre-filter: nearly all human UAs contain none of these.
	var lower string
	for i := range Agents {
		for _, t := range Agents[i].UATokens {
			if containsFold(ua, t, &lower) {
				return Agents[i].Name
			}
		}
	}
	return ""
}

// containsFold is a case-insensitive substring test; lower caches the
// lowercased ua across calls so we lowercase at most once, and only when the
// UA is not already lowercase-matchable cheaply.
func containsFold(ua, token string, lower *string) bool {
	if *lower == "" {
		*lower = strings.ToLower(ua)
	}
	return strings.Contains(*lower, token)
}

// AgentVerdict is the outcome of verifying an agent claim against an IP.
type AgentVerdict uint8

const (
	// AgentUnknown means we hold no (or insufficient) data to judge the claim.
	AgentUnknown AgentVerdict = iota
	// AgentVerified means the IP provably belongs to the claimed agent.
	AgentVerified
	// AgentUnverified means the IP is provably not the claimed agent's.
	AgentUnverified
)

func (v AgentVerdict) String() string {
	switch v {
	case AgentVerified:
		return "verified"
	case AgentUnverified:
		return "unverified"
	}
	return "unknown"
}

// AgentMethod tells how a verification succeeded.
type AgentMethod string

const (
	MethodNone  AgentMethod = ""
	MethodRange AgentMethod = "range"
	MethodASN   AgentMethod = "asn"
	MethodRDNS  AgentMethod = "rdns"
)
