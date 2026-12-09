package ipintel

import (
	"strings"
	"unicode"

	"antibot/decision/signal"
)

// Name-keyword heuristics are intentionally weak indicators: callers mark
// them as such (Info.ClassByName) and score them with reduced confidence.
var (
	hostingWords     = []string{"hosting", "datacenter", "datacentre", "colocation", "colo", "vps", "cloud", "server", "servers", "dedicated", "vserver", "webhost", "serverhub", "hoster"}
	mobileWords      = []string{"mobile", "wireless", "cellular", "gsm", "lte", "mobil", "mobilfunk", "movil"}
	residentialWords = []string{"broadband", "cable", "dsl", "adsl", "vdsl", "fiber", "fibre", "ftth", "telecom", "telekom", "telecomunicazioni", "telecomunicaciones", "communications", "residential", "kabel", "internet service"}
	educationWords   = []string{"university", "universite", "universitat", "universidad", "college", "school", "education", "academic", "edu", "research"}
	governmentWords  = []string{"government", "ministry", "gov", "federal", "municipal", "parliament"}
)

// classifyOrg returns the ASN class implied by an AS organisation name alone,
// or "" when nothing matches. Resolution order: hosting, mobile, residential,
// education, government.
func classifyOrg(org string) signal.ASNClass {
	if org == "" {
		return ""
	}
	lower := strings.ToLower(org)
	tokens := strings.FieldsFunc(lower, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	has := func(words []string) bool {
		for _, w := range words {
			if strings.IndexByte(w, ' ') >= 0 {
				if strings.Contains(lower, w) {
					return true
				}
				continue
			}
			for _, t := range tokens {
				if t == w || (len(w) >= 5 && strings.HasPrefix(t, w)) {
					return true
				}
			}
		}
		return false
	}
	switch {
	case has(hostingWords):
		return "hosting"
	case has(mobileWords):
		return signal.ASNClass("mobile")
	case has(residentialWords):
		return signal.ASNClass("residential")
	case has(educationWords):
		return signal.ASNClass("education")
	case has(governmentWords):
		return signal.ASNClass("government")
	}
	return ""
}
