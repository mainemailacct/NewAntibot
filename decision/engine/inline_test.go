package engine_test

import (
	"context"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"antibot/decision/engine"
	"antibot/decision/engine/enginetest"
	"antibot/decision/signal"
	"antibot/decision/signals/l3browser"
)

func inlineFake(name string, ph []signal.Phase, defs []signal.Def, sigs ...signal.Signal) signal.Collector {
	f := &enginetest.FakeCollector{CName: name, CLayer: defs[0].Layer, CDefs: defs, Signals: sigs}
	return enginetest.InlineFake{FakeCollector: f, PhaseList: ph}
}

// blockingIO is an I/O-style collector that blocks until its context ends (a hung Redis).
func blockingIO(name string, ph []signal.Phase, defs []signal.Def) signal.Collector {
	f := &enginetest.FakeCollector{CName: name, CLayer: defs[0].Layer, CDefs: defs, Delay: time.Hour}
	return enginetest.PhasedFake{FakeCollector: f, PhaseList: ph}
}

// An inline collector is never timed out, even when it is far slower than the collector timeout.
func TestInlineCollectorHasNoTimeout(t *testing.T) {
	d1 := []signal.Def{def("l3.in.a", 3, 2, signal.CatProxy)}
	slowInline := &enginetest.FakeCollector{CName: "inl", CLayer: 3, CDefs: d1, Signals: []signal.Signal{sig("l3.in.a", 1, 1)}, Delay: 80 * time.Millisecond, IgnoreCtx: true}
	d2 := []signal.Def{def("l1.io.a", 1, 2, signal.CatProxy)}
	slowIO := &enginetest.FakeCollector{CName: "io", CLayer: 1, CDefs: d2, Signals: []signal.Signal{sig("l1.io.a", 1, 1)}, Delay: 80 * time.Millisecond, IgnoreCtx: true}
	both := []signal.Phase{signal.PhaseRequest}
	e := mustNew(t, engine.Config{CollectorTimeout: 10 * time.Millisecond}, nil,
		enginetest.InlineFake{FakeCollector: slowInline, PhaseList: both},
		enginetest.PhasedFake{FakeCollector: slowIO, PhaseList: both})
	d := e.Decide(context.Background(), rc(), engine.Policy{})
	if len(d.Degraded) != 1 || d.Degraded[0] != "io" {
		t.Fatalf("only the I/O collector may time out: %v", d.Degraded)
	}
	if d.Features["l3.in.a"] != 1 || d.Features["l1.io.a"] != 0 {
		t.Fatalf("features %v", d.Features)
	}
}

// The webdriver veto survives every I/O collector timing out (T-027b requirement 1).
func TestSensorPhaseVetoSurvivesIOCollectorTimeouts(t *testing.T) {
	sensor := []signal.Phase{signal.PhaseSensor}
	veto := sig("l3.auto.webdriver", 1, 1)
	veto.Veto = signal.VetoBot
	e := mustNew(t, engine.Config{CollectorTimeout: 5 * time.Millisecond, SensorCollectorTimeout: 5 * time.Millisecond}, nil,
		blockingIO("io1", sensor, []signal.Def{def("l4.io.a", 4, 1, signal.CatProxy)}),
		inlineFake("wd", sensor, []signal.Def{def("l3.auto.webdriver", 3, 1, signal.CatAutomationTool)}, veto),
		blockingIO("io2", sensor, []signal.Def{def("l4.io.b", 4, 1, signal.CatProxy)}),
	)
	r := rc()
	r.Phase = signal.PhaseSensor
	d := e.Decide(context.Background(), r, engine.Policy{Mode: engine.ModePermissive})
	if d.Action != engine.ActionDeceive || d.VetoedBy != "l3.auto.webdriver" {
		t.Fatalf("webdriver must be vetoed: %+v", d)
	}
	if len(d.Degraded) != 2 || d.Degraded[0] != "io1" || d.Degraded[1] != "io2" {
		t.Fatalf("degraded %v", d.Degraded)
	}
}

// The sensor phase has its own (larger) I/O timeout.
func TestSensorCollectorTimeoutIsSeparate(t *testing.T) {
	defs := []signal.Def{def("l4.io.a", 4, 1, signal.CatProxy)}
	f := &enginetest.FakeCollector{CName: "io", CLayer: 4, CDefs: defs, Signals: []signal.Signal{sig("l4.io.a", 1, 1)}, Delay: 30 * time.Millisecond}
	both := []signal.Phase{signal.PhaseRequest, signal.PhaseSensor}
	e := mustNew(t, engine.Config{CollectorTimeout: 10 * time.Millisecond, SensorCollectorTimeout: 200 * time.Millisecond}, nil, enginetest.PhasedFake{FakeCollector: f, PhaseList: both})
	if d := e.Decide(context.Background(), rc(), engine.Policy{}); len(d.Degraded) != 1 {
		t.Fatalf("request phase should time out at 10ms: %v", d.Degraded)
	}
	r := rc()
	r.Phase = signal.PhaseSensor
	if d := e.Decide(context.Background(), r, engine.Policy{}); len(d.Degraded) != 0 || d.Features["l4.io.a"] != 1 {
		t.Fatalf("sensor phase should allow 200ms: %+v", d)
	}
	// Default.
	e2 := mustNew(t, engine.Config{}, nil)
	_ = e2
	if engine.DefaultSensorCollectorTimeout != 50*time.Millisecond {
		t.Fatal("default sensor timeout must be 50ms")
	}
}

// Stress: GOMAXPROCS=1, CPU hogs and heavy concurrent Decide load; the real l3browser collector
// (inline) must never degrade and a webdriver payload must always be vetoed.
func TestInlineCollectorsNeverDegradeUnderStarvation(t *testing.T) {
	old := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(old)
	wd := true
	payload := &signal.SensorData{V: 1, L3: &signal.SensorL3{Webdriver: &wd}}
	// An I/O-style collector that burns CPU past the timeout, like a starved Redis round trip.
	sensor := []signal.Phase{signal.PhaseSensor}
	io := &enginetest.FakeCollector{CName: "io", CLayer: 4, CDefs: []signal.Def{def("l4.io.a", 4, 1, signal.CatProxy)}, Delay: time.Hour}
	e := mustNew(t, engine.Config{SensorCollectorTimeout: 2 * time.Millisecond}, nil, l3browser.New(), enginetest.PhasedFake{FakeCollector: io, PhaseList: sensor})

	stop := make(chan struct{})
	var hogs sync.WaitGroup
	for i := 0; i < 8; i++ {
		hogs.Add(1)
		go func() {
			defer hogs.Done()
			x := 0
			for {
				select {
				case <-stop:
					return
				default:
					for j := 0; j < 1_000_000; j++ {
						x += j
					}
					if x == 42 {
						runtime.Gosched()
					}
				}
			}
		}()
	}
	var bad, total atomic.Int64
	var wg sync.WaitGroup
	for g := 0; g < 64; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				r := &signal.RequestContext{
					RequestID: "r", ClientIP: netip.MustParseAddr("203.0.113.9"), Phase: signal.PhaseSensor, Sensor: payload,
					Attrs: map[string]string{signal.AttrSensorStatus: signal.SensorStatusOK},
				}
				d := e.Decide(context.Background(), r, engine.Policy{Mode: engine.ModePermissive})
				total.Add(1)
				if d.Action != engine.ActionDeceive || d.VetoedBy != "l3.auto.webdriver" {
					bad.Add(1)
				}
				for _, n := range d.Degraded {
					if n == "l3browser" {
						bad.Add(1)
					}
				}
			}
		}()
	}
	wg.Wait()
	close(stop)
	hogs.Wait()
	if bad.Load() != 0 || total.Load() != 64*25 {
		t.Fatalf("%d of %d decisions lost the inline verdict", bad.Load(), total.Load())
	}
}
