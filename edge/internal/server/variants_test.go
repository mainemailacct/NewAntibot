package server

import (
	"bytes"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"antibot/decision/engine"
	"antibot/edge/internal/variant"
	"antibot/internal/contract"
)

var scriptSrcRe = regexp.MustCompile(`src="/__ab/s/([^"]+)" integrity="([^"]+)"`)

// variantEnv is a sensorEnv whose bundle is a manifest-v2 build with 4 variants (ids 0..3) sharing the test variant's map and program.
func newVariantEnv(t *testing.T) (*sensorEnv, variant.File) {
	t.Helper()
	e := newSensorEnv(t, nil)
	raw, err := os.ReadFile(filepath.Join("..", "variant", "testdata", "vm_vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vec struct {
		Variant variant.File `json:"variant"`
	}
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(e.dir, "variants"), 0o755); err != nil {
		t.Fatal(err)
	}
	var mv []map[string]any
	for id := 0; id < 4; id++ {
		f := vec.Variant
		f.ID = id
		b, _ := json.Marshal(f)
		if err := os.WriteFile(filepath.Join(e.dir, "variants", strconv.Itoa(id)+".json"), b, 0o644); err != nil {
			t.Fatal(err)
		}
		js := fmt.Sprintf("/* variant %d */", id)
		name := fmt.Sprintf("sensor.b1a2c3.%d.js", id)
		if err := os.WriteFile(filepath.Join(e.dir, name), []byte(js), 0o644); err != nil {
			t.Fatal(err)
		}
		s := sha512.Sum384([]byte(js))
		mv = append(mv, map[string]any{"id": id, "file": name, "sri": "sha384-" + base64.StdEncoding.EncodeToString(s[:])})
	}
	mp := filepath.Join(e.dir, "manifest.json")
	mraw, _ := os.ReadFile(mp)
	var m map[string]any
	_ = json.Unmarshal(mraw, &m)
	m["schemaVersion"], m["variants"] = 2, mv
	out, _ := json.Marshal(m)
	if err := os.WriteFile(mp, out, 0o644); err != nil {
		t.Fatal(err)
	}
	e.h.bundle.reload()
	return e, vec.Variant
}

// variantWire renames payload (original names) with f.Map and adds vm {var, tok} computed like the sensor does.
func variantWire(t *testing.T, f variant.File, varID int, tid, payload string, mut func(vm map[string]any)) string {
	t.Helper()
	v, err := variant.New(f)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(payload)))
	dec.UseNumber()
	var root map[string]any
	if err := dec.Decode(&root); err != nil {
		t.Fatal(err)
	}
	tok, err := v.Token(root, tid)
	if err != nil {
		t.Fatal(err)
	}
	vm := map[string]any{"var": varID, "tok": tok}
	if mut != nil {
		mut(vm)
	}
	root["vm"] = vm
	var rename func(x any, path string) any
	rename = func(x any, path string) any {
		switch c := x.(type) {
		case map[string]any:
			if variant.DynamicPaths[path] {
				return c
			}
			out := make(map[string]any, len(c))
			for k, val := range c {
				p := k
				if path != "" {
					p = path + "." + k
				}
				name, ok := f.Map[p]
				if !ok {
					name = "zz_" + k // not in the variant map: must be rejected
				}
				out[name] = rename(val, p)
			}
			return out
		case []any:
			out := make([]any, len(c))
			for i, val := range c {
				out[i] = rename(val, path)
			}
			return out
		}
		return x
	}
	b, _ := json.Marshal(rename(root, ""))
	return string(b)
}

func TestVariantPageAndScripts(t *testing.T) {
	e, _ := newVariantEnv(t)
	e.putLink(baseLink("vl"))
	e.phased(engine.ActionAllow, engine.ActionAllow)
	seen := map[int]int{}
	for i := 0; i < 240; i++ {
		p := e.loadPage(t, "/vl")
		m := scriptSrcRe.FindStringSubmatch(p.body)
		if m == nil {
			t.Fatalf("no script tag in %s", p.body)
		}
		tk, err := contract.VerifyTicket(e.cfg.TokenKey, p.ticket, e.now)
		if err != nil || tk.Var == nil {
			t.Fatalf("ticket %+v %v", tk, err)
		}
		if want := fmt.Sprintf("b1a2c3.%d.js", *tk.Var); m[1] != want {
			t.Fatalf("script %q want %q", m[1], want)
		}
		rec := e.get("/__ab/s/" + m[1])
		js := body(rec)
		if rec.Code != 200 || !strings.Contains(js, fmt.Sprintf("variant %d", *tk.Var)) {
			t.Fatalf("variant script: %d %q", rec.Code, js)
		}
		s := sha512.Sum384([]byte(js))
		if m[2] != "sha384-"+base64.StdEncoding.EncodeToString(s[:]) {
			t.Fatal("SRI of the page does not match the served script")
		}
		seen[*tk.Var]++
	}
	for id := 0; id < 4; id++ {
		if seen[id] < 30 || seen[id] > 90 { // uniform: expected 60 +- ~5 sigma
			t.Fatalf("variant %d picked %d/240 times: %v", id, seen[id], seen)
		}
	}
	// Everything outside the manifest is refused: unknown ids, non-canonical ids, the server-only files, the plain bundle name with an id.
	for _, p := range []string{"b1a2c3.4.js", "b1a2c3.01.js", "b1a2c3.-1.js", "b1a2c3.x.js", "b1a2c3..js", "variants/0.json", "0.json", "b1a2c3.0.json", "b1a2c3.0.js.map", "other.0.js"} {
		if rec := e.get("/__ab/s/" + p); rec.Code != 404 {
			t.Errorf("/__ab/s/%s: %d, want 404", p, rec.Code)
		}
	}
	if rec := e.get("/__ab/s/b1a2c3.js"); rec.Code != 200 { // the plain bundle stays available (old pages)
		t.Errorf("plain bundle %d", rec.Code)
	}
}

func TestVariantCollect(t *testing.T) {
	e, f := newVariantEnv(t)
	e.putLink(baseLink("vc"))
	e.phased(engine.ActionAllow, engine.ActionAllow)
	payload := samplePayload(t)
	run := func(name string, mk func(tid string, varID int) string, wantInvalid bool) {
		t.Helper()
		p := e.loadPage(t, "/vc")
		tk, _ := contract.VerifyTicket(e.cfg.TokenKey, p.ticket, e.now)
		res := e.collect(t, p, mk(tk.TID, *tk.Var))
		rc := e.sensorRC()
		got := rc.Attrs["sensor_status"]
		if wantInvalid != (got == "invalid") {
			t.Fatalf("%s: sensor_status %q (u=%s)", name, got, res.U)
		}
		if rc.Attrs["variant"] != strconv.Itoa(*tk.Var) {
			t.Fatalf("%s: attr variant %q want %d", name, rc.Attrs["variant"], *tk.Var)
		}
		evs := e.eventsFor(rc.RequestID)
		if len(evs) == 0 || evs[len(evs)-1].Variant == nil || *evs[len(evs)-1].Variant != *tk.Var {
			t.Fatalf("%s: event variant not set", name)
		}
		if !wantInvalid && rc.Sensor == nil || wantInvalid && rc.Sensor != nil {
			t.Fatalf("%s: sensor data presence wrong", name)
		}
		if !wantInvalid && (rc.Sensor.VM == nil || rc.Sensor.VM.Var != *tk.Var) {
			t.Fatalf("%s: vm not decoded: %+v", name, rc.Sensor.VM)
		}
	}
	run("valid", func(tid string, id int) string { return variantWire(t, f, id, tid, payload, nil) }, false)
	run("wrong vm.var", func(tid string, id int) string {
		return variantWire(t, f, id, tid, payload, func(vm map[string]any) { vm["var"] = (id + 1) % 4 })
	}, true)
	run("bad token", func(tid string, id int) string {
		return variantWire(t, f, id, tid, payload, func(vm map[string]any) { vm["tok"] = strings.Repeat("A", 22) })
	}, true)
	run("missing token", func(tid string, id int) string {
		return variantWire(t, f, id, tid, payload, func(vm map[string]any) { delete(vm, "tok") })
	}, true)
	run("token of another ticket", func(tid string, id int) string {
		return variantWire(t, f, id, strings.Repeat("a", 22), payload, nil)
	}, true)
	run("payload tampered after the token", func(tid string, id int) string {
		w := variantWire(t, f, id, tid, payload, nil)
		return strings.Replace(w, `"`+f.Map["dur"]+`":`, `"`+f.Map["dur"]+`":1`, 1)
	}, true)
	run("forged variant map (renames not in this variant)", func(tid string, id int) string {
		g := f
		g.Map = map[string]string{}
		for k, v := range f.Map {
			g.Map[k] = "x" + v
		}
		return variantWire(t, g, id, tid, payload, nil)
	}, true)
	run("plain unrenamed payload", func(tid string, id int) string { return payload }, true)
}

// A replayed envelope (the snapshot is single use) is invalid even with a perfect token.
func TestVariantReplay(t *testing.T) {
	e, f := newVariantEnv(t)
	e.putLink(baseLink("vr"))
	e.phased(engine.ActionAllow, engine.ActionAllow)
	p := e.loadPage(t, "/vr")
	tk, _ := contract.VerifyTicket(e.cfg.TokenKey, p.ticket, e.now)
	env := e.envelope(t, p.ticket, variantWire(t, f, *tk.Var, tk.TID, samplePayload(t), nil))
	withDev := func(r *http.Request) {
		if p.dev != nil {
			r.AddCookie(p.dev)
		}
	}
	e.collectRaw(env, withDev)
	if rc := e.sensorRC(); rc.Attrs["sensor_status"] != "ok" {
		t.Fatalf("first use: %q", rc.Attrs["sensor_status"])
	}
	e.collectRaw(env, withDev)
	if rc := e.sensorRC(); rc.Attrs["sensor_status"] != "invalid" {
		t.Fatalf("replay: %q", rc.Attrs["sensor_status"])
	}
}

// A manifest without variants (M2 / v1) keeps the single-bundle behaviour: no var in the ticket, no vm required.
func TestNoVariantsKeepsM2(t *testing.T) {
	e := newSensorEnv(t, nil)
	e.putLink(baseLink("nv"))
	e.phased(engine.ActionAllow, engine.ActionAllow)
	p := e.loadPage(t, "/nv")
	tk, _ := contract.VerifyTicket(e.cfg.TokenKey, p.ticket, e.now)
	if tk.Var != nil || !strings.Contains(p.body, `src="/__ab/s/b1a2c3.js"`) {
		t.Fatalf("expected the single bundle, ticket var %v", tk.Var)
	}
	e.collect(t, p, samplePayload(t))
	if rc := e.sensorRC(); rc.Attrs["sensor_status"] != "ok" || rc.Attrs["variant"] != "" {
		t.Fatalf("attrs %v", rc.Attrs)
	}
}

// Variant files that cannot be validated disable the variants (single bundle) instead of serving unvalidated scripts.
func TestBrokenVariantsFallBack(t *testing.T) {
	e, _ := newVariantEnv(t)
	if l, p := e.h.bundle.variantCounts(); l != 4 || p != 4 {
		t.Fatalf("healthy bundle must report 4/4 variants, got %d/%d", l, p)
	}
	if err := os.Remove(filepath.Join(e.dir, "variants", "2.json")); err != nil {
		t.Fatal(err)
	}
	// touch the manifest so the store reloads
	mp := filepath.Join(e.dir, "manifest.json")
	raw, _ := os.ReadFile(mp)
	_ = os.WriteFile(mp, append(raw, ' '), 0o644)
	e.h.bundle.reload()
	if b := e.h.bundle.current(); b == nil || len(b.varIDs) != 0 {
		t.Fatalf("variants must be disabled: %+v", b)
	}
	// Item 22: the lost polymorphism is visible (metric + readyz flag), not only in a warning log.
	if l, p := e.h.bundle.variantCounts(); l != 0 || p != 4 {
		t.Fatalf("degraded bundle must report 0/4 variants, got %d/%d", l, p)
	}
	mfs, err := e.h.metrics.Reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]float64{}
	for _, mf := range mfs {
		if mf.GetName() == "ab_sensor_variants_loaded" || mf.GetName() == "ab_sensor_variants_promised" {
			got[mf.GetName()] = mf.GetMetric()[0].GetGauge().GetValue()
		}
	}
	if got["ab_sensor_variants_loaded"] != 0 || got["ab_sensor_variants_promised"] != 4 {
		t.Fatalf("metrics %v", got)
	}
	if rec := e.get("/readyz"); !strings.Contains(rec.Body.String(), `"sensorVariants":false`) {
		t.Fatalf("readyz %s", rec.Body.String())
	}
}
