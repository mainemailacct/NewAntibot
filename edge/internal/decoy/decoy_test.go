package decoy

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"
	"testing"
)

// denylist holds real brand / trademark names a generated decoy must never contain.
var denylist = []string{
	"apple", "google", "amazon", "microsoft", "samsung", "nike", "adidas", "ikea", "walmart", "ebay", "alibaba", "sony", "tesla", "facebook",
	"instagram", "paypal", "netflix", "spotify", "coca", "pepsi", "starbucks", "mcdonald", "toyota", "bmw", "mercedes", "volkswagen", "gucci",
	"prada", "rolex", "lego", "zara", "uniqlo", "costco", "target", "etsy", "shopify", "wikipedia", "twitter", "tiktok", "youtube", "huawei",
	"xiaomi", "dell", "lenovo", "asus", "canon", "nikon", "philips", "bosch", "dyson", "nespresso", "tupperware", "ford", "honda", "visa", "mastercard",
}

func TestDeterministicPerSeed(t *testing.T) {
	for _, s := range []string{"a", "seed-1", "Zm9v~bGlk~abcd1234"} {
		a, b := Render(s, "~x", "N"), Render(s, "~x", "N")
		if !bytes.Equal(a, b) {
			t.Fatalf("seed %q not stable", s)
		}
		if bytes.Equal(a, Render(s+"2", "~x", "N")) {
			t.Fatalf("different seeds render the same page")
		}
	}
}

func TestAllTemplatesAppear(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		seen[TemplateFor(fmt.Sprintf("s%d", i))] = true
	}
	for _, tp := range templates {
		if !seen[tp] {
			t.Fatalf("template %s never chosen", tp)
		}
	}
}

var hrefRe = regexp.MustCompile(`href="[^"]*"`)

func TestNoBrandNames(t *testing.T) {
	for i := 0; i < 400; i++ {
		// Link targets carry random base64 seeds that may spell anything; brand names matter in the visible text.
		page := strings.ToLower(hrefRe.ReplaceAllString(string(Render(fmt.Sprintf("seed-%d", i), "", "N")), ""))
		for _, w := range denylist {
			if strings.Contains(page, w) {
				t.Fatalf("seed %d contains denylisted name %q", i, w)
			}
		}
	}
	var all []string
	for _, l := range [][]string{adjectives, materials, nouns, topics, verbs, sentences} {
		all = append(all, l...)
	}
	words := strings.ToLower(strings.Join(all, " "))
	for _, w := range denylist {
		if strings.Contains(words, w) {
			t.Fatalf("word list contains %q", w)
		}
	}
}

var extRe = regexp.MustCompile(`(?i)(src|href|action|srcset|poster)\s*=\s*["']?(https?:)?//|<script|<img|<link|<iframe|url\(|@import`)

func TestNoExternalResourcesAndNoindex(t *testing.T) {
	for i := 0; i < 100; i++ {
		page := string(Render(fmt.Sprintf("seed-%d", i), "~s~m", "NONCE"))
		if extRe.MatchString(page) {
			t.Fatalf("external resource or script in page %d", i)
		}
		if !strings.Contains(page, `name="robots" content="noindex`) {
			t.Fatal("missing noindex")
		}
	}
}

func TestMazeLinks(t *testing.T) {
	link := regexp.MustCompile(`href="(/__ab/d/[^"]+)"`)
	page := string(Render("root", "~L~M", "N"))
	ms := link.FindAllStringSubmatch(page, -1)
	if len(ms) < 6 {
		t.Fatalf("only %d internal links", len(ms))
	}
	want := Children("root", "~L~M", len(ms))
	for i, m := range ms {
		if m[1] != Prefix+want[i] || !strings.HasSuffix(m[1], "~L~M") || !ValidSeed(strings.TrimPrefix(m[1], Prefix)) {
			t.Fatalf("link %d = %q", i, m[1])
		}
	}
	for _, h := range regexp.MustCompile(`href="([^"]*)"`).FindAllStringSubmatch(page, -1) {
		if !strings.HasPrefix(h[1], Prefix) {
			t.Fatalf("non-internal href %q", h[1])
		}
	}
}

func TestValidSeed(t *testing.T) {
	for _, s := range []string{"", "a b", "a/b", "a?b", strings.Repeat("a", MaxSeedLen+1), "<x>"} {
		if ValidSeed(s) {
			t.Fatalf("%q accepted", s)
		}
	}
	if !ValidSeed("abc-DEF_123~x.y") {
		t.Fatal("valid seed rejected")
	}
}
