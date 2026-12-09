// Package l1quic emits L1 QUIC-fingerprint signals for HTTP/3 requests: clients
// whose QUIC ClientHello/transport parameters match a known HTTP library, and
// browser User-Agents whose QUIC fingerprint matches no known profile of that
// browser family (architecture 17.1).
//
// The signals are silent for HTTP/1.1 and HTTP/2 requests and whenever the edge
// could not capture the Initial packets (attrs ja4q/qtp empty).
package l1quic

import (
	"context"
	"strings"

	"antibot/decision/signal"
	"antibot/decision/signals/l1tls"
)

// Signal IDs.
const (
	IDProfileMismatch = "l1.quic.profile_mismatch"
	IDLibrary         = "l1.quic.library"
)

type collector struct{ db *ProfileDB }

// New returns the L1 QUIC collector. A nil db uses the embedded profiles.
func New(db *ProfileDB) signal.Collector {
	if db == nil {
		db = NewProfileDB()
	}
	return &collector{db: db}
}

func (c *collector) Name() string { return "l1quic" }

// Inline marks the collector as CPU-only: the engine runs it without a timeout.
func (c *collector) Inline() bool        { return true }
func (c *collector) Layer() signal.Layer { return signal.LayerNetwork }

// Defs returns the signal Defs of the collector (used by the catalogue generator).
func Defs() []signal.Def { return (&collector{}).Defs() }

func (c *collector) Defs() []signal.Def {
	return []signal.Def{
		{ID: IDProfileMismatch, Layer: signal.LayerNetwork, DefaultWeight: 1.5, Category: signal.CatSpoofedClient,
			Description: "QUIC fingerprint matches no known profile of the claimed browser family"},
		{ID: IDLibrary, Layer: signal.LayerNetwork, DefaultWeight: 2.0, Category: signal.CatAutomationTool,
			Description: "QUIC fingerprint is a known HTTP/3 library"},
	}
}

func (c *collector) Collect(ctx context.Context, rc *signal.RequestContext) ([]signal.Signal, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if rc == nil || (rc.Phase != "" && rc.Phase != signal.PhaseRequest) {
		return nil, nil
	}
	if rc.Transport != "h3" && rc.Attrs[signal.AttrTransport] != "h3" {
		return nil, nil
	}
	ja4q, qtp := rc.Attrs[signal.AttrJA4Q], rc.Attrs[signal.AttrQTP]
	if ja4q == "" && qtp == "" {
		return nil, nil // capture failed: no evidence either way
	}
	var out []signal.Signal
	m := c.db.Match(ja4q, qtp)
	if lib := m.Library; lib != nil {
		conf := 0.7
		if m.LibraryBoth {
			conf = 0.9
		}
		out = append(out, signal.Signal{ID: IDLibrary, Layer: signal.LayerNetwork, Score: 1, Confidence: conf,
			Detail: "QUIC client is " + lib.Name, Evidence: map[string]string{"profile": lib.ID, "family": lib.Family}})
	}
	claimed := string(l1tls.ClaimedEngine(rc.UserAgent, rc.Enrich.Device))
	if claimed == "" || strings.HasPrefix(claimed, "lib") {
		return out, nil
	}
	if !c.db.HasBrowserFamily(claimed) {
		return out, nil // no QUIC profile of this family: nothing to compare against
	}
	if !c.db.MatchesFamily(claimed, ja4q, qtp) {
		ev := map[string]string{"claimed": claimed}
		if m.Browser != nil {
			ev["matched"] = m.Browser.Family
		}
		out = append(out, signal.Signal{ID: IDProfileMismatch, Layer: signal.LayerNetwork, Score: 1, Confidence: 0.7,
			Detail: "QUIC fingerprint does not match a known " + claimed + " profile", Evidence: ev})
	}
	return out, nil
}
