// Package l7botauth implements the Web Bot Auth collector (architecture 16.3,
// 16.9, request phase, I/O). It verifies RFC 9421 Ed25519 signatures tagged
// "web-bot-auth" against the agent's key directory, which is read from the Redis
// cache only: a cache miss never blocks the request (the directory is fetched
// in the background and the request is evaluated as unsigned).
//
// Whitelisted agents are handled by the engine before collectors run; this
// collector only sees what remains.
package l7botauth

import (
	"context"
	"fmt"
	"strings"
	"time"

	"antibot/decision/botauth"
	"antibot/decision/signal"
)

// Signal IDs.
const (
	IDVerified = "l7.botauth.verified"
	IDDeclared = "l7.botauth.declared"
	IDInvalid  = "l7.botauth.invalid"
)

var defs = []signal.Def{
	{ID: IDVerified, Layer: signal.LayerChallenge, DefaultWeight: 0, Category: signal.CatVerifiedAgent, Veto: signal.VetoAllow,
		Description: "Valid Web Bot Auth signature (RFC 9421, Ed25519) from an agent host in AB_BOTAUTH_TRUSTED"},
	{ID: IDDeclared, Layer: signal.LayerChallenge, DefaultWeight: 3.0, Category: signal.CatAutomationTool,
		Description: "Valid Web Bot Auth signature from an agent that is not trusted: an honest, self-identified bot"},
	{ID: IDInvalid, Layer: signal.LayerChallenge, DefaultWeight: 2.5, Category: signal.CatAutomationTool,
		Description: "Web Bot Auth signature present but invalid (bad signature, stale created/expires, missing coverage or unknown key)"},
}

// Defs returns the signal Defs (used by the catalogue generator).
func Defs() []signal.Def { return append([]signal.Def(nil), defs...) }

// Directory is the part of botauth.Directory the collector needs.
type Directory interface {
	Lookup(ctx context.Context, host string) ([]botauth.JWK, botauth.State, error)
}

// Config configures the collector.
type Config struct {
	// Trusted lists agent hosts (lowercase) whose valid signatures veto-allow (AB_BOTAUTH_TRUSTED).
	Trusted []string
	// Now is a clock for tests.
	Now func() time.Time
}

// ParseTrusted splits the AB_BOTAUTH_TRUSTED comma list.
func ParseTrusted(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.ToLower(strings.TrimSpace(p)); p != "" {
			out = append(out, p)
		}
	}
	return out
}

type collector struct {
	dir     Directory
	trusted map[string]bool
	now     func() time.Time
}

// New returns the Web Bot Auth collector. With a nil dir it emits nothing.
func New(dir Directory, cfg Config) signal.Collector {
	c := &collector{dir: dir, trusted: map[string]bool{}, now: cfg.Now}
	if c.now == nil {
		c.now = time.Now
	}
	for _, h := range cfg.Trusted {
		c.trusted[strings.ToLower(strings.TrimSpace(h))] = true
	}
	return c
}

func (*collector) Name() string        { return "l7botauth" }
func (*collector) Layer() signal.Layer { return signal.LayerChallenge }
func (*collector) Defs() []signal.Def  { return Defs() }
func (*collector) Phases() []signal.Phase {
	return []signal.Phase{signal.PhaseRequest}
}

func message(rc *signal.RequestContext) (*botauth.Message, string, string) {
	m := &botauth.Message{Method: rc.Method, Scheme: "http", Authority: rc.Host, Path: rc.Path, Query: rc.RawQuery,
		Header: make(map[string][]string, len(rc.Headers))}
	if rc.TLS != nil {
		m.Scheme = "https"
	}
	var sigInput, sig []string
	for _, h := range rc.Headers {
		n := strings.ToLower(h.Name)
		m.Header[n] = append(m.Header[n], h.Value)
		switch n {
		case "signature-input":
			sigInput = append(sigInput, h.Value)
		case "signature":
			sig = append(sig, h.Value)
		}
	}
	return m, strings.Join(sigInput, ", "), strings.Join(sig, ", ")
}

func invalid(score float64, detail string) []signal.Signal {
	return []signal.Signal{{ID: IDInvalid, Layer: signal.LayerChallenge, Score: score, Confidence: 0.9, Detail: detail}}
}

// Collect implements signal.Collector. A directory (Redis) error is returned as
// a collector error; a request without a web-bot-auth signature costs one header scan.
func (c *collector) Collect(ctx context.Context, rc *signal.RequestContext) ([]signal.Signal, error) {
	if c.dir == nil || rc == nil {
		return nil, nil
	}
	hasSig := false
	for _, h := range rc.Headers {
		if strings.EqualFold(h.Name, "signature-input") {
			hasSig = true
			break
		}
	}
	if !hasSig {
		return nil, nil
	}
	msg, sin, sg := message(rc)
	sigs, err := botauth.ParseSignatures(sin, sg)
	if err != nil {
		if strings.Contains(strings.ToLower(sin), botauth.Tag) {
			return invalid(0.8, "malformed web-bot-auth signature"), nil
		}
		return nil, nil // other uses of RFC 9421 are not ours
	}
	var wba *botauth.Signature
	for i := range sigs {
		if sigs[i].Tag == botauth.Tag {
			wba = &sigs[i]
			break
		}
	}
	if wba == nil {
		return nil, nil
	}
	agent, ok := msg.Header["signature-agent"]
	if !ok || len(agent) == 0 {
		return invalid(0.6, "web-bot-auth signature without Signature-Agent"), nil
	}
	host, err := botauth.AgentHost(strings.Join(agent, ", "))
	if err != nil {
		return invalid(0.8, "unusable Signature-Agent"), nil
	}
	if err := wba.CheckWebBotAuth(msg, c.now()); err != nil {
		return invalid(0.8, "web-bot-auth policy: "+err.Error()), nil
	}
	keys, state, err := c.dir.Lookup(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("l7botauth: %w", err)
	}
	switch state {
	case botauth.Miss, botauth.Negative:
		return nil, nil // evaluated unsigned; the next request uses the cache
	}
	pub, found := botauth.FindKey(keys, wba.KeyID)
	if !found {
		return invalid(0.8, "signing key not in the agent directory"), nil
	}
	if err := wba.Verify(msg, pub); err != nil {
		return invalid(1, "web-bot-auth signature does not verify"), nil
	}
	ev := map[string]string{"agent": host}
	if c.trusted[host] {
		return []signal.Signal{{ID: IDVerified, Layer: signal.LayerChallenge, Score: 1, Confidence: 1, Veto: signal.VetoAllow,
			Category: signal.CatVerifiedAgent, Detail: "verified web bot: " + host, Evidence: ev}}, nil
	}
	return []signal.Signal{{ID: IDDeclared, Layer: signal.LayerChallenge, Score: 1, Confidence: 0.9,
		Category: signal.CatAutomationTool, Detail: "declared web bot: " + host, Evidence: ev}}, nil
}
