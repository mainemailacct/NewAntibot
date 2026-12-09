// Package l2session implements the sensor-phase layer-2 session checks: did the
// visitor's device fetch the sensor script and keep the cookie set by the
// sensor page (architecture 15.4, 15.9). Both are weak, moderate-weight
// signals: strict privacy modes, content blockers and Safari ITP legitimately
// break either, so neither alone (nor both together) can reach the balanced
// Challenge threshold.
package l2session

import (
	"context"

	"antibot/decision/signal"
)

// Signal IDs.
const (
	IDScriptMissing   = "l2.subres.script_missing"
	IDCookieNotStored = "l2.cookie.not_persisted"
)

const (
	weightScript = 1.2
	weightCookie = 1.0
)

var defs = []signal.Def{
	{ID: IDScriptMissing, Layer: signal.LayerHTTP, DefaultWeight: weightScript, Category: signal.CatUnknownBot,
		Description: "The device never fetched or revalidated the sensor script although it posted a sensor payload (HTTP-only client replaying a page)"},
	{ID: IDCookieNotStored, Layer: signal.LayerHTTP, DefaultWeight: weightCookie, Category: signal.CatUnknownBot,
		Description: "The device cookie set by the sensor page did not come back on the collect request (cookieless client; strict privacy modes also do this)"},
}

// Defs returns the signal Defs (used by the catalogue generator).
func Defs() []signal.Def { return append([]signal.Def(nil), defs...) }

type collector struct{}

// New returns the sensor-phase L2 session collector.
func New() signal.Collector { return collector{} }

func (collector) Name() string { return "l2session" }

// Inline marks the collector as CPU-only: the engine runs it without a timeout (T-027b).
func (collector) Inline() bool           { return true }
func (collector) Layer() signal.Layer    { return signal.LayerHTTP }
func (collector) Defs() []signal.Def     { return Defs() }
func (collector) Phases() []signal.Phase { return []signal.Phase{signal.PhaseSensor} }

// Collect emits the session signals. Absent attrs are neutral. When the sensor
// never ran (nojs, error, invalid) the script/cookie facts are already
// explained by the l3.sensor.* signal and are not double counted.
func (collector) Collect(_ context.Context, rc *signal.RequestContext) ([]signal.Signal, error) {
	if rc == nil || rc.Attrs == nil {
		return nil, nil
	}
	switch rc.Attrs[signal.AttrSensorStatus] {
	case signal.SensorStatusNoJS, signal.SensorStatusError, signal.SensorStatusInvalid:
		return nil, nil
	}
	var out []signal.Signal
	if rc.Attrs[signal.AttrSubresJS] == signal.SubresMissing {
		out = append(out, signal.Signal{ID: IDScriptMissing, Layer: signal.LayerHTTP, Score: 1, Confidence: 0.8,
			Detail: "Sensor script was not fetched by this device"})
	}
	if rc.Attrs[signal.AttrCookiePersisted] == "0" {
		out = append(out, signal.Signal{ID: IDCookieNotStored, Layer: signal.LayerHTTP, Score: 1, Confidence: 0.7,
			Detail: "Device cookie was not persisted"})
	}
	return out, nil
}
