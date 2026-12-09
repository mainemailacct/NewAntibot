package server

import (
	"bytes"
	"encoding/json"
	"image/png"
	"net/http"
	"strings"
	"testing"

	"antibot/decision/engine"
	"antibot/decision/signal"
	"antibot/edge/internal/challenge"
	"antibot/internal/contract"
)

// toPuzzle drives the full ladder to the puzzle page and returns its boot data and the gap offset.
func (e *chalEnv) toPuzzle(t *testing.T, slug string) (*page, challenge.PuzzleBoot, int, string) {
	t.Helper()
	pg, pp := e.toPow(t, slug, samplePayload(t))
	n := solve(t, e.cfg.TokenKey, pp.boot.T, e.now)
	vr := e.verify(contract.PowVerifyPath, verifyBodyJSON(pp.boot.T, n, nil), pg.dev)
	if !strings.HasPrefix(vr.U, contract.PuzzlePagePath+"?t=") {
		t.Fatalf("expected puzzle page url, got %q", vr.U)
	}
	rec := e.get(vr.U)
	rb := body(rec)
	if rec.Code != 200 {
		t.Fatalf("puzzle page %d", rec.Code)
	}
	var boot challenge.PuzzleBoot
	parseBoot(t, rb, &boot)
	nonce := nonceRe.FindStringSubmatch(rb)
	if nonce == nil || rec.Header().Get("Content-Security-Policy") != contract.ChallengeCSP(nonce[1]) {
		t.Fatalf("puzzle csp %q", rec.Header().Get("Content-Security-Policy"))
	}
	for _, want := range []string{`type="range"`, `name="website"`, "Do another check instead", `aria-hidden="true"`} {
		if !strings.Contains(rb, want) {
			t.Errorf("puzzle page lacks %s", want)
		}
	}
	tk := mustTicket(t, e, boot.T)
	seed, _ := contract.DecodePowSeed(tk.Seed)
	gx, gy := challenge.Geometry(seed)
	if boot.PY != gy || boot.Max != challenge.PuzzleMaxX || boot.HP != "website" {
		t.Fatalf("boot %+v gap=%d,%d", boot, gx, gy)
	}
	return pg, boot, gx, vr.U
}

func puzzleEnv(t *testing.T, flag bool, mode string) *chalEnv {
	e := newChalEnv(t, func(c *configT, _ *Options) { c.InteractiveEnabled = flag })
	l := baseLink("pz")
	l.Protection.Mode, l.Protection.ChallengeType = mode, "interactive"
	e.putLink(l)
	e.script(engine.ActionChallenge, engine.ActionChallenge, func(rc *signal.RequestContext) engine.Action {
		if rc.Attrs[signal.AttrPuzzleStatus] != "" {
			return engine.ActionAllow
		}
		return engine.ActionChallenge
	})
	return e
}

func TestPuzzleHappyPath(t *testing.T) {
	e := puzzleEnv(t, true, "balanced")
	pg, boot, gx, pageURL := e.toPuzzle(t, "pz")
	// Images.
	bg := e.get(boot.Img)
	if bg.Code != 200 || bg.Header().Get("Content-Type") != "image/png" || bg.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("bg %d %v", bg.Code, bg.Header())
	}
	if img, err := png.Decode(bytes.NewReader(bg.Body.Bytes())); err != nil || img.Bounds().Dx() != challenge.PuzzleW {
		t.Fatalf("bg png: %v", err)
	}
	if pc := e.get(boot.Piece); pc.Code != 200 || pc.Header().Get("Content-Type") != "image/png" {
		t.Fatalf("piece %d", pc.Code)
	}
	if e.get("/__ab/c/z.png?t=bad").Code != 404 || e.get("/__ab/c/z?t=bad").Code != 404 {
		t.Fatal("bad puzzle ticket served")
	}
	// A within-tolerance answer passes (and the puzzle ticket is not a PoW ticket).
	if r := e.verify(contract.PowVerifyPath, verifyBodyJSON(boot.T, 0, nil), pg.dev); !e.isDecoy(r.U) {
		t.Fatalf("puzzle ticket accepted at pow verify: %q", r.U)
	}
	// ...which consumed nothing: the puzzle still works.
	pb := func(x int, extra map[string]any) string {
		m := map[string]any{"v": 1, "t": boot.T, "x": x, "ms": 2100,
			"l6": map[string]any{"drag": map[string]any{"n": 40, "pathLen": 210.5, "straightness": .92, "durMs": 2100}}}
		for k, v := range extra {
			m[k] = v
		}
		return jsonStr(m)
	}
	res := e.verify(contract.PuzzleVerifyPath, pb(gx+challenge.Tolerance, nil), pg.dev)
	if e.isDecoy(res.U) || !strings.HasPrefix(res.U, "https://shop.example.com/") || res.clr == nil {
		t.Fatalf("puzzle verify %q", res.U)
	}
	rc := e.lastChal()
	if rc.Attrs[signal.AttrPuzzleStatus] != "solved" || rc.Attrs[signal.AttrPuzzleMs] == "" || rc.Behavior == nil || rc.Behavior.Drag == nil || rc.Behavior.Drag.N != 40 || len(rc.Prior) == 0 {
		t.Fatalf("puzzle rc attrs=%v behavior=%+v", rc.Attrs, rc.Behavior)
	}
	if ev := e.sink.last(t); ev.EventType != contract.EventTypeChallengePass || ev.Phase != contract.PhaseChallenge {
		t.Fatalf("%+v", ev)
	}
	// Single use.
	if again := e.verify(contract.PuzzleVerifyPath, pb(gx, nil), pg.dev); !e.isDecoy(again.U) {
		t.Fatalf("replay %q", again.U)
	}
	if e.get(pageURL).Code != 404 {
		t.Fatal("consumed puzzle still served")
	}
}

func TestPuzzleFailures(t *testing.T) {
	cases := map[string]func(gx int) map[string]any{
		"wrong offset": func(gx int) map[string]any { return map[string]any{"x": gx + challenge.Tolerance + 1} },
		"honeypot":     func(gx int) map[string]any { return map[string]any{"x": gx, "hp": "http://spam"} },
		"out of range": func(gx int) map[string]any { return map[string]any{"x": 100000} },
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			e := puzzleEnv(t, true, "strict")
			pg, boot, gx, _ := e.toPuzzle(t, "pz")
			m := map[string]any{"v": 1, "t": boot.T, "ms": 900}
			for k, v := range mk(gx) {
				m[k] = v
			}
			res := e.verify(contract.PuzzleVerifyPath, jsonStr(m), pg.dev)
			if !e.isDecoy(res.U) || res.clr != nil {
				t.Fatalf("%q", res.U)
			}
			if ev := e.sink.last(t); name != "out of range" && (ev.EventType != contract.EventTypeChallengeFail || e.lastChal().Attrs[signal.AttrPuzzleStatus] != "failed") {
				t.Fatalf("%+v attrs=%v", ev, e.lastChal().Attrs)
			}
		})
	}
	t.Run("get on verify", func(t *testing.T) {
		e := puzzleEnv(t, true, "strict")
		if e.get(contract.PuzzleVerifyPath).Code != http.StatusMethodNotAllowed {
			t.Fatal("GET allowed")
		}
	})
}

func TestPuzzleAlternativePowRound(t *testing.T) {
	e := puzzleEnv(t, true, "balanced")
	pg, boot, _, _ := e.toPuzzle(t, "pz")
	if !strings.HasPrefix(boot.Alt, contract.PowPagePath+"?t=") {
		t.Fatalf("alt %q", boot.Alt)
	}
	pp := e.getPow(t, boot.Alt)
	n := solve(t, e.cfg.TokenKey, pp.boot.T, e.now)
	// The engine still says CHALLENGE: after the extra round there is no second puzzle (fail open).
	res := e.verify(contract.PowVerifyPath, verifyBodyJSON(pp.boot.T, n, nil), pg.dev)
	if !strings.HasPrefix(res.U, "https://shop.example.com/") || res.clr == nil {
		t.Fatalf("alt round %q", res.U)
	}
}

func TestPuzzleNeverInPermissiveOrWithoutFlag(t *testing.T) {
	// Permissive + interactive: the ladder degrades to invisible; the sensor phase fails open.
	e := puzzleEnv(t, true, "permissive")
	pg := e.loadPage(t, "/pz")
	if res := e.collect(t, pg, samplePayload(t)); !strings.HasPrefix(res.U, "https://shop.example.com/") {
		t.Fatalf("permissive: %q", res.U)
	}
	// Flag off: PoW is issued but the ambiguous challenge phase ends in ALLOW.
	e2 := puzzleEnv(t, false, "strict")
	pg2, pp := e2.toPow(t, "pz", samplePayload(t))
	n := solve(t, e2.cfg.TokenKey, pp.boot.T, e2.now)
	if res := e2.verify(contract.PowVerifyPath, verifyBodyJSON(pp.boot.T, n, nil), pg2.dev); !strings.HasPrefix(res.U, "https://shop.example.com/") {
		t.Fatalf("flag off: %q", res.U)
	}
}

func jsonStr(m map[string]any) string { b, _ := json.Marshal(m); return string(b) }
