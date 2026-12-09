// Command catalog prints the signal catalogue (architecture 15.9) as JSON,
// sorted by ID:
//
//	go run ./decision/cmd/catalog > contracts/signal-catalog.json
//
// To add a collector package, add its Defs() to Sources below and regenerate.
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"antibot/decision/signal"
	"antibot/decision/signals/l1ip"
	"antibot/decision/signals/l1proxy"
	"antibot/decision/signals/l1quic"
	"antibot/decision/signals/l1tcp"
	"antibot/decision/signals/l1tls"
	"antibot/decision/signals/l2http"
	"antibot/decision/signals/l2session"
	"antibot/decision/signals/l3browser"
	"antibot/decision/signals/l4device"
	"antibot/decision/signals/l4history"
	"antibot/decision/signals/l5consistency"
	"antibot/decision/signals/l6behavior"
	"antibot/decision/signals/l7botauth"
	"antibot/decision/signals/l7challenge"
	"antibot/decision/signals/l7keyhist"
	"antibot/decision/signals/l8nav"
	"antibot/decision/signals/l8pool"
	"antibot/decision/signals/l8trap"
)

// Entry is one catalogue row.
type Entry struct {
	ID            string  `json:"id"`
	Layer         int     `json:"layer"`
	DefaultWeight float64 `json:"defaultWeight"`
	Category      string  `json:"category"`
	Description   string  `json:"description"`
	Veto          string  `json:"veto"` // none|allow|bot
}

// edgeLocal mirrors Defs that live in the edge (edge/internal is not importable
// from here): l7.token.clearance from edge/internal/wire.ClearanceCollector.
var edgeLocal = []signal.Def{
	{ID: "l7.token.clearance", Layer: signal.LayerChallenge, DefaultWeight: -3.0, Description: "Valid challenge clearance cookie bound to this client"},
}

// Sources returns every Def source included in the catalogue.
func Sources() [][]signal.Def {
	return [][]signal.Def{l1ip.Defs(), l1proxy.Defs(), l1tcp.Defs(), l1tls.Defs(), l1quic.Defs(), l2http.Defs(), l2session.Defs(), l3browser.Defs(), l4device.Defs(), l4history.Defs(), l5consistency.Defs(),
		l6behavior.Defs(), l7challenge.Defs(), l7keyhist.Defs(), l7botauth.Defs(), l8nav.Defs(), l8trap.Defs(), l8pool.Defs(), edgeLocal}
}

// Build registers all Defs (failing on duplicates) and returns the sorted catalogue.
func Build() ([]Entry, error) {
	reg := signal.NewRegistry()
	for _, src := range Sources() {
		if err := reg.Register(src...); err != nil {
			return nil, err
		}
	}
	all := reg.All()
	out := make([]Entry, 0, len(all))
	for _, d := range all {
		v := "none"
		switch d.Veto {
		case signal.VetoAllow:
			v = "allow"
		case signal.VetoBot:
			v = "bot"
		}
		out = append(out, Entry{d.ID, int(d.Layer), d.DefaultWeight, string(d.Category), d.Description, v})
	}
	return out, nil
}

// JSON renders the catalogue exactly as committed (2-space indent, trailing newline).
func JSON() ([]byte, error) {
	e, err := Build()
	if err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func main() {
	b, err := JSON()
	if err != nil {
		fmt.Fprintln(os.Stderr, "catalog:", err)
		os.Exit(1)
	}
	os.Stdout.Write(b)
}
