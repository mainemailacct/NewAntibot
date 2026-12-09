package challenge

import (
	"bytes"
	"image/png"
	"strings"
	"testing"
)

func TestGeometryDeterministicAndInRange(t *testing.T) {
	for i := 0; i < 200; i++ {
		seed := []byte{byte(i), byte(i >> 3), 7, 9}
		x, y := Geometry(seed)
		x2, y2 := Geometry(seed)
		if x != x2 || y != y2 || x < PieceSize || x > PuzzleMaxX || y < 0 || y > PuzzleH-PieceSize {
			t.Fatalf("seed %d: %d,%d", i, x, y)
		}
	}
}

func TestPNGs(t *testing.T) {
	seed := []byte("0123456789abcdef")
	bg, err := png.Decode(bytes.NewReader(BackgroundPNG(seed)))
	if err != nil || bg.Bounds().Dx() != PuzzleW || bg.Bounds().Dy() != PuzzleH {
		t.Fatalf("bg: %v", err)
	}
	pc, err := png.Decode(bytes.NewReader(PiecePNG(seed)))
	if err != nil || pc.Bounds().Dx() != PieceSize {
		t.Fatalf("piece: %v", err)
	}
	if !bytes.Equal(BackgroundPNG(seed), BackgroundPNG(seed)) || bytes.Equal(BackgroundPNG(seed), BackgroundPNG([]byte("another-seed-xyz"))) {
		t.Fatal("not deterministic per seed")
	}
	// The gap is dark at its centre.
	gx, gy := Geometry(seed)
	r, g, b, _ := bg.At(gx+PieceSize/2, gy+PieceSize/2).RGBA()
	if r>>8 != 30 || g>>8 != 30 || b>>8 != 30 {
		t.Fatalf("gap colour %d %d %d", r>>8, g>>8, b>>8)
	}
}

func TestPages(t *testing.T) {
	p := PowPage("NONCE", PowBoot{T: "t</script>", Alg: "sha256", Bits: 17, Seed: "s", From: "sensor", V: "/__ab/c/verify", W: "/w.js", WSRI: "sha384-x"}, "/c.js", "sha384-y", "")
	for _, want := range []string{`nonce="NONCE"`, `integrity="sha384-y"`, `role="status"`, `<noscript>`, `noindex`, `Checking your browser`} {
		if !strings.Contains(p, want) {
			t.Errorf("pow page lacks %q", want)
		}
	}
	if strings.Contains(p, "t</script>") || strings.Count(p, "</script>") != 2 {
		t.Error("boot data not escaped")
	}
	z := PuzzlePage("N", PuzzleBoot{T: "t", V: "/v", Img: "/i.png", Piece: "/p.png", W: PuzzleW, H: PuzzleH, PW: PieceSize, PY: 10, Max: PuzzleMaxX, Alt: "/__ab/c/p?t=x", HP: "website"}, "/c.js", "sha384-y", "")
	for _, want := range []string{`type="range"`, `name="website"`, `Do another check instead`, `tabindex="-1"`} {
		if !strings.Contains(z, want) {
			t.Errorf("puzzle page lacks %q", want)
		}
	}
	if !strings.Contains(UnavailablePage("N"), "temporarily unavailable") {
		t.Error("unavailable page")
	}
}

func TestHoneypotAnchorsMarkup(t *testing.T) {
	for _, styled := range []bool{true, false} {
		a := Anchors("TOK.MAC", styled)
		for _, want := range []string{`href="/__ab/hp/TOK.MAC"`, `aria-hidden="true"`, `tabindex="-1"`, `rel="nofollow"`, ` hidden`} {
			if !strings.Contains(a, want) {
				t.Fatalf("styled=%v: missing %q in %s", styled, want, a)
			}
		}
		if strings.Contains(a, "style=") {
			t.Fatalf("styled=%v: inline style would be blocked by the CSP: %s", styled, a)
		}
		// Every anchor sits in a container that is removed from rendering and from the accessibility tree.
		if strings.Count(a, "<a ") != strings.Count(a, `tabindex="-1"`) {
			t.Fatalf("anchor without tabindex=-1: %s", a)
		}
	}
	if !strings.Contains(Anchors("T", true), "ab-h1") || !strings.Contains(Anchors("T", true), "ab-h2") {
		t.Fatal("styled anchors need both hiding classes")
	}
	if !strings.Contains(baseStyle, ".ab-h1{display:none}") || !strings.Contains(baseStyle, "left:-10000px") {
		t.Fatal("hiding classes missing from the nonce'd style block")
	}
	p := PowPage("N", PowBoot{T: "t"}, "/c.js", "sha384-y", Anchors("T", true))
	if !strings.Contains(p, `href="/__ab/hp/T"`) || strings.Contains(p, "style=\"") {
		t.Fatalf("pow page: %s", p)
	}
}
