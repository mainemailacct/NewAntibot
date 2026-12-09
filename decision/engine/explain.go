package engine

import (
	"fmt"
	"sort"
	"strings"

	"antibot/decision/signal"
)

// Explain renders a multi-line human-readable explanation of a Decision.
func Explain(d Decision) string {
	var b strings.Builder
	fmt.Fprintf(&b, "action=%s risk=%.1f log-odds=%+.3f category=%q", d.Action, d.Risk, d.LogOdds, d.Category)
	if d.Action == ActionChallenge {
		fmt.Fprintf(&b, " challenge=%s", d.ChallengeType)
	}
	if d.Action == ActionDeceive || d.Action == ActionBlock {
		fmt.Fprintf(&b, " bot_action=%s", d.BotAction)
	}
	b.WriteByte('\n')
	if d.VetoedBy != "" {
		fmt.Fprintf(&b, "decided by: %s\n", d.VetoedBy)
	}
	if len(d.Degraded) > 0 {
		fmt.Fprintf(&b, "degraded: %s\n", strings.Join(d.Degraded, ", "))
	}
	if d.ModelVersion != "" {
		fmt.Fprintf(&b, "model: %s adj=%+.3f applied=%t\n", d.ModelVersion, d.ModelLogOdds, d.ModelApplied)
	}
	if len(d.LayerTotals) > 0 {
		layers := make([]int, 0, len(d.LayerTotals))
		for l := range d.LayerTotals {
			layers = append(layers, int(l))
		}
		sort.Ints(layers)
		b.WriteString("layers:\n")
		for _, l := range layers {
			fmt.Fprintf(&b, "  L%d %+.3f\n", l, d.LayerTotals[signal.Layer(l)])
		}
	}
	if len(d.Contributions) > 0 {
		b.WriteString("contributions:\n")
		for _, c := range d.Contributions {
			fmt.Fprintf(&b, "  %+.3f  %s (L%d, w=%.2f, score=%.2f, conf=%.2f)", c.Points, c.SignalID, c.Layer, c.Weight, c.Score, c.Confidence)
			if c.Detail != "" {
				fmt.Fprintf(&b, " - %s", c.Detail)
			}
			b.WriteByte('\n')
		}
	}
	if len(d.Reasons) > 0 {
		b.WriteString("reasons: " + strings.Join(d.Reasons, "; ") + "\n")
	}
	fmt.Fprintf(&b, "engine=%s duration=%s\n", d.EngineVersion, d.Duration)
	return b.String()
}
