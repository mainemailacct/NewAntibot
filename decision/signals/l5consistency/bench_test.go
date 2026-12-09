package l5consistency

import (
	"context"
	"testing"

	"antibot/decision/signals/l4device/devtest"
)

// BenchmarkCollect measures a realistic full payload (Chrome on Windows) and a
// spoofing payload that fires several signals. Budget: < 20 us per collect.
func BenchmarkCollect(b *testing.B) {
	c := New(nil)
	ctx := context.Background()
	for _, bc := range []struct {
		name string
		idx  int
		spf  bool
	}{{"human", 0, false}, {"spoof", 0, true}} {
		cs := devtest.Humans()
		if bc.spf {
			cs = devtest.Spoofs()
		}
		rc := cs[bc.idx].RC
		b.Run(bc.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if _, err := c.Collect(ctx, rc); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
