// Package decoy renders the edge's generated decoy pages (architecture 16.4): plausible,
// generic, brand-free "catalogue", "listing", "search results" and "article" pages that are
// deterministic per seed, `noindex`, load no external resources and link to further decoy
// pages (a maze) so that a scraper that follows them is easy to recognise.
//
// Wording is intentionally generic (plain nouns and adjectives); a test asserts that no
// real brand or trademark name from a denylist ever appears.
package decoy

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"html"
	"math/rand/v2"
	"strconv"
	"strings"
)

// Prefix is the route prefix of generated decoy pages.
const Prefix = "/__ab/d/"

// Template names.
const (
	Catalogue = "catalogue"
	Listing   = "listing"
	Search    = "search"
	Article   = "article"
)

var templates = [...]string{Catalogue, Listing, Search, Article}

// MaxSeedLen bounds an accepted seed (including any suffix the caller appends).
const MaxSeedLen = 160

// ValidSeed reports whether s is a usable seed: 1..MaxSeedLen of [A-Za-z0-9_~.-].
func ValidSeed(s string) bool {
	if s == "" || len(s) > MaxSeedLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '~' || c == '.') {
			return false
		}
	}
	return true
}

// TemplateFor returns the template a seed renders with.
func TemplateFor(seed string) string { return templates[newRand(seed, "tpl").IntN(len(templates))] }

func newRand(seed, salt string) *rand.Rand {
	h := sha256.Sum256([]byte("ab-decoy-1|" + salt + "|" + seed))
	return rand.New(rand.NewPCG(binary.LittleEndian.Uint64(h[0:8]), binary.LittleEndian.Uint64(h[8:16])))
}

// Children returns the seeds of the internal links of the page for seed (n of them),
// each with suffix appended. They are a pure function of (seed, i).
func Children(seed, suffix string, n int) []string {
	out := make([]string, n)
	for i := range out {
		h := sha256.Sum256([]byte("ab-decoy-1|child|" + seed + "|" + strconv.Itoa(i)))
		out[i] = base64.RawURLEncoding.EncodeToString(h[:8]) + suffix
	}
	return out
}

var (
	adjectives = []string{"Classic", "Compact", "Durable", "Everyday", "Folding", "Handy", "Light", "Modern", "Natural", "Portable", "Reliable", "Simple", "Sturdy", "Soft", "Tidy", "Warm"}
	materials  = []string{"oak", "steel", "cotton", "ceramic", "linen", "bamboo", "glass", "leather", "cedar", "wool", "copper", "paper"}
	nouns      = []string{"table", "lamp", "shelf", "basket", "bottle", "chair", "bowl", "frame", "blanket", "rack", "stool", "planter", "notebook", "kettle", "mirror", "clock"}
	topics     = []string{"garden planning", "home storage", "seasonal cooking", "weekend repairs", "small spaces", "cleaning basics", "travel packing", "indoor plants", "morning routines", "budget shopping"}
	verbs      = []string{"choose", "care for", "organise", "compare", "plan", "maintain", "store", "prepare"}
	sentences  = []string{
		"Most people find that a little planning at the start saves a lot of time later.",
		"It helps to write down what you already have before buying anything new.",
		"Small changes made regularly tend to work better than one big effort.",
		"Check the dimensions carefully and leave some room for later changes.",
		"Many readers like to start with the simplest option and adjust over time.",
		"Keep the things you use every day within easy reach.",
		"A short checklist makes the whole process easier to follow.",
		"Whatever you decide, take your time and compare a few alternatives first.",
		"Simple materials usually last longer and are easier to repair.",
		"Ask friends or family what has worked for them before you decide.",
	}
)

type item struct {
	name, desc, price string
	link              string
}

func makeItems(r *rand.Rand, children []string) []item {
	out := make([]item, len(children))
	for i, c := range children {
		name := adjectives[r.IntN(len(adjectives))] + " " + materials[r.IntN(len(materials))] + " " + nouns[r.IntN(len(nouns))]
		out[i] = item{
			name:  name,
			desc:  sentences[r.IntN(len(sentences))],
			price: strconv.Itoa(5+r.IntN(190)) + "." + pad2(r.IntN(100)),
			link:  Prefix + c,
		}
	}
	return out
}

func pad2(n int) string {
	if n < 10 {
		return "0" + strconv.Itoa(n)
	}
	return strconv.Itoa(n)
}

const css = `body{font:16px/1.5 Georgia,serif;margin:0;color:#222;background:#fafafa}header,main,footer{max-width:46rem;margin:0 auto;padding:1rem}` +
	`h1{font-size:1.6rem}ul{list-style:none;padding:0}li{padding:.6rem 0;border-bottom:1px solid #ddd}a{color:#1a4f8a}small{color:#666}`

// Render returns the HTML page for seed. nonce is the CSP style nonce the caller puts
// in its Content-Security-Policy header; suffix is appended to every internal link seed.
func Render(seed, suffix, nonce string) []byte {
	r := newRand(seed, "page")
	tpl := TemplateFor(seed)
	n := 6 + r.IntN(5)
	kids := Children(seed, suffix, n)
	items := makeItems(r, kids)
	topic := topics[r.IntN(len(topics))]

	var sb strings.Builder
	sb.Grow(4096)
	title := ""
	var body strings.Builder
	switch tpl {
	case Catalogue:
		title = strings.ToUpper(topic[:1]) + topic[1:] + " catalogue"
		body.WriteString("<h1>" + esc(title) + "</h1><p>Browse our current range. Prices include tax.</p><ul>")
		for _, it := range items {
			body.WriteString(`<li><a href="` + it.link + `">` + esc(it.name) + `</a> &ndash; ` + it.price + `<br><small>` + esc(it.desc) + `</small></li>`)
		}
		body.WriteString("</ul>")
	case Listing:
		title = "Latest in " + topic
		body.WriteString("<h1>" + esc(title) + "</h1><ul>")
		for i, it := range items {
			body.WriteString(`<li>` + strconv.Itoa(i+1) + `. <a href="` + it.link + `">` + esc(it.name) + `</a><br><small>` + esc(it.desc) + `</small></li>`)
		}
		body.WriteString("</ul>")
	case Search:
		q := materials[r.IntN(len(materials))] + " " + nouns[r.IntN(len(nouns))]
		title = "Results for " + q
		body.WriteString("<h1>" + esc(title) + "</h1><p>" + strconv.Itoa(len(items)*3+r.IntN(20)) + " results</p><ul>")
		for _, it := range items {
			body.WriteString(`<li><a href="` + it.link + `">` + esc(it.name) + `</a><br><small>` + esc(it.desc) + ` ` + it.price + `</small></li>`)
		}
		body.WriteString("</ul>")
	default: // Article
		title = "How to " + verbs[r.IntN(len(verbs))] + ": " + topic
		body.WriteString("<h1>" + esc(title) + "</h1>")
		for p := 0; p < 3+r.IntN(3); p++ {
			body.WriteString("<p>")
			for s := 0; s < 2+r.IntN(3); s++ {
				body.WriteString(esc(sentences[r.IntN(len(sentences))]) + " ")
			}
			body.WriteString("</p>")
		}
		body.WriteString("<h2>Related reading</h2><ul>")
		for _, it := range items {
			body.WriteString(`<li><a href="` + it.link + `">` + esc(it.name) + `</a></li>`)
		}
		body.WriteString("</ul>")
	}
	sb.WriteString(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>`)
	sb.WriteString(esc(title))
	sb.WriteString(`</title><style nonce="` + nonce + `">` + css + `</style></head><body><header><strong>Home goods</strong></header><main>`)
	sb.WriteString(body.String())
	sb.WriteString(`</main><footer><small>&copy; Home goods. All rights reserved.</small></footer></body></html>`)
	return []byte(sb.String())
}

func esc(s string) string { return html.EscapeString(s) }
