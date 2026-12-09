package server

import (
	"net/url"
	"sort"
	"strings"

	"antibot/decision/signal"
	"antibot/internal/contract"
)

// parseHTTPURL accepts only absolute http/https URLs with a host, so that URL
// building can never yield javascript:, data: or other schemes.
func parseHTTPURL(raw string) (*url.URL, bool) {
	if raw == "" || len(raw) > 4096 {
		return nil, false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return nil, false
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		u.Scheme = strings.ToLower(u.Scheme)
		return u, true
	}
	return nil, false
}

// urlHost returns the host (no port, path or query) of raw, or "".
func urlHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func containsFold(list []string, v string) bool {
	for _, s := range list {
		if strings.EqualFold(s, v) {
			return true
		}
	}
	return false
}

// ruleMatches reports whether every specified match field contains the
// visitor's value (an omitted field matches anything).
func ruleMatches(m contract.TargetMatch, e *signal.Enrichment) bool {
	if len(m.Countries) > 0 && (e.Country == "" || !containsFold(m.Countries, e.Country)) {
		return false
	}
	if len(m.Devices) > 0 && (e.Device.Type == "" || !containsFold(m.Devices, e.Device.Type)) {
		return false
	}
	if len(m.OS) > 0 && (e.Device.OS == "" || !containsFold(m.OS, e.Device.OS)) {
		return false
	}
	return true
}

// pickTarget returns the destination of the highest-priority matching
// targeting rule (ties: first in list) whose URL is valid, else the link's
// default destination.
func pickTarget(l *contract.LinkConfig, e *signal.Enrichment) (dest string, targeted bool) {
	best := -1
	for i := range l.Targeting {
		r := &l.Targeting[i]
		if !ruleMatches(r.Match, e) {
			continue
		}
		if _, ok := parseHTTPURL(r.DestinationURL); !ok {
			continue
		}
		if best < 0 || r.Priority > l.Targeting[best].Priority {
			best = i
		}
	}
	if best >= 0 {
		return l.Targeting[best].DestinationURL, true
	}
	return l.DestinationURL, false
}

// geoViolation reports whether country is excluded by the geo-fence. An
// unknown country (no geo data) is never treated as a violation.
func geoViolation(g *contract.GeoFence, country string) bool {
	if g == nil || country == "" || len(g.Countries) == 0 {
		return false
	}
	in := containsFold(g.Countries, country)
	switch g.Mode {
	case "allow":
		return !in
	case "deny":
		return in
	}
	return false
}

type queryPair struct{ key, raw string }

func splitQuery(raw string) []queryPair {
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, "&")
	out := make([]queryPair, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			continue
		}
		k := p
		if i := strings.IndexByte(p, '='); i >= 0 {
			k = p[:i]
		}
		if dk, err := url.QueryUnescape(k); err == nil {
			k = dk
		}
		out = append(out, queryPair{key: k, raw: p})
	}
	return out
}

// buildDestination merges the incoming query into dest according to paramMode
// and appends link-level parameters (only when absent). With the default
// destination_wins an affiliate ID baked into dest can never be overwritten.
func buildDestination(dest *url.URL, incomingRawQuery, mode string, appendParams map[string]string) string {
	destPairs := splitQuery(dest.RawQuery)
	var inc []queryPair
	if mode != contract.ParamDropIncoming {
		inc = splitQuery(incomingRawQuery)
	}
	if len(destPairs) == 0 && len(inc) == 0 && len(appendParams) == 0 {
		return dest.String()
	}
	res := make([]queryPair, 0, len(destPairs)+len(inc)+len(appendParams))
	has := make(map[string]struct{}, len(destPairs)+len(inc))
	if mode == contract.ParamIncomingWins {
		incKeys := make(map[string]struct{}, len(inc))
		for _, p := range inc {
			incKeys[p.key] = struct{}{}
		}
		for _, p := range destPairs {
			if _, over := incKeys[p.key]; !over {
				res = append(res, p)
				has[p.key] = struct{}{}
			}
		}
		for _, p := range inc {
			res = append(res, p)
			has[p.key] = struct{}{}
		}
	} else {
		for _, p := range destPairs {
			res = append(res, p)
			has[p.key] = struct{}{}
		}
		for _, p := range inc {
			if _, dup := has[p.key]; !dup {
				res = append(res, p)
			}
		}
		for _, p := range inc {
			has[p.key] = struct{}{}
		}
	}
	if len(appendParams) > 0 {
		keys := make([]string, 0, len(appendParams))
		for k := range appendParams {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if _, ok := has[k]; ok || k == "" {
				continue
			}
			res = append(res, queryPair{key: k, raw: url.QueryEscape(k) + "=" + url.QueryEscape(appendParams[k])})
		}
	}
	var sb strings.Builder
	for i, p := range res {
		if i > 0 {
			sb.WriteByte('&')
		}
		sb.WriteString(p.raw)
	}
	u := *dest
	u.RawQuery = sb.String()
	return u.String()
}

// resolveDecoy applies protection.decoyUrl ?? domain.defaultDecoyUrl ??
// orgDefaultDecoyUrl ?? AB_DEFAULT_DECOY_URL, skipping unusable values.
func resolveDecoy(l *contract.LinkConfig, d *contract.DomainConfig, global string) string {
	if u, ok := configuredDecoy(l, d); ok {
		return u
	}
	if u, ok := parseHTTPURL(global); ok {
		return u.String()
	}
	return "https://example.com/"
}

// configuredDecoy returns the first usable of protection.decoyUrl, domain.defaultDecoyUrl and orgDefaultDecoyUrl.
func configuredDecoy(l *contract.LinkConfig, d *contract.DomainConfig) (string, bool) {
	cands := make([]*string, 0, 3)
	if l != nil {
		cands = append(cands, l.Protection.DecoyURL)
	}
	if d != nil {
		cands = append(cands, d.DefaultDecoyURL)
	}
	if l != nil {
		cands = append(cands, l.OrgDefaultDecoyURL)
	}
	for _, c := range cands {
		if c != nil {
			if u, ok := parseHTTPURL(*c); ok {
				return u.String(), true
			}
		}
	}
	return "", false
}
