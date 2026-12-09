// Package challenge renders the edge's neutral PoW / puzzle pages and the
// puzzle images (architecture 16.3). Pages are unbranded, accessible, load no
// external resources and run under the challenge CSP (contract.ChallengeCSP):
// the only script is the manifest's challenge bundle, the only data is a JSON
// block (`<script id="ab-boot" type="application/json">`).
package challenge

import (
	"encoding/json"
	"strings"
)

// BootID is the id of the JSON data block on every challenge page.
const BootID = "ab-boot"

// PowBoot is the data block of the PoW page (read by the challenge client, T-033).
type PowBoot struct {
	T    string `json:"t"`              // PoW ticket (sent back as verify "t")
	Alg  string `json:"alg"`            // sha256 | argon2id
	Bits int    `json:"bits"`           // required leading zero bits
	Seed string `json:"seed"`           // base64url of the 16 raw seed bytes
	From string `json:"from,omitempty"` // request | sensor | puzzle (extra round)
	V    string `json:"v"`              // verify endpoint
	W    string `json:"w"`              // worker script URL
	WSRI string `json:"wsri"`           // worker SRI
}

// PuzzleBoot is the data block of the puzzle page.
type PuzzleBoot struct {
	T     string `json:"t"`     // puzzle ticket
	V     string `json:"v"`     // verify endpoint (POST {v:1,t,x,ms,hp,l6})
	Img   string `json:"img"`   // background PNG (with the gap)
	Piece string `json:"piece"` // piece PNG
	W     int    `json:"w"`     // background width
	H     int    `json:"h"`     // background height
	PW    int    `json:"pw"`    // piece width = height
	PY    int    `json:"py"`    // piece top (same as the gap)
	Max   int    `json:"max"`   // largest valid x
	Alt   string `json:"alt"`   // accessible alternative: extra PoW round (page URL)
	HP    string `json:"hp"`    // honeypot input name (must stay empty)
}

const baseStyle = `body{margin:0;font:16px/1.5 system-ui,sans-serif;color:#222;background:#fff}main{max-width:32rem;margin:15vh auto;padding:0 1rem;text-align:center}` +
	`h1{font-size:1.25rem;font-weight:600}.bar{height:4px;margin:1.5rem auto;max-width:16rem;background:#e5e5e5;border-radius:2px;overflow:hidden}` +
	`.bar i{display:block;height:100%;width:40%;background:#555}@media (prefers-reduced-motion:no-preference){.bar i{animation:ab 1.4s ease-in-out infinite alternate}}` +
	`@keyframes ab{from{margin-left:0}to{margin-left:60%}}@media (prefers-color-scheme:dark){body{color:#ddd;background:#111}.bar{background:#333}.bar i{background:#aaa}}` +
	`a{color:inherit}.pz{position:relative;margin:1rem auto;touch-action:none}.pz img{display:block;max-width:100%}#ab-piece{position:absolute;left:0}` +
	`input[type=range]{width:100%}.hp{position:absolute;left:-10000px;width:1px;height:1px;overflow:hidden}` +
	`.ab-h1{display:none}.ab-h2{position:absolute;left:-10000px;top:auto;width:1px;height:1px;overflow:hidden}.ab-h2 a{display:block;width:1px;height:1px;overflow:hidden}`

func head(title, nonce string) string {
	return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>` +
		title + `</title><style nonce="` + nonce + `">` + baseStyle + `</style></head><body>`
}

func boot(v any) string {
	b, _ := json.Marshal(v) // escapes <, > and &: the data block cannot be closed early
	return `<script id="` + BootID + `" type="application/json">` + string(b) + `</script>`
}

// HoneypotPrefix is the route of honeypot anchors.
const HoneypotPrefix = "/__ab/hp/"

// Anchors returns the hidden honeypot anchors for token (architecture 16.4). They are invisible to
// sighted, screen-reader and keyboard users: `display:none`, an off-screen 1x1 box, `aria-hidden="true"`,
// `tabindex="-1"` and `rel="nofollow"`. With styled = false (pages whose CSP has no style-src, such as the
// sensor page and the M1 interstitial) the classes cannot be used, so the wrapper carries the HTML
// `hidden` attribute (display:none from the user-agent stylesheet, which CSP does not block). No inline
// styles are ever emitted.
func Anchors(token string, styled bool) string {
	href := HoneypotPrefix + token
	if !styled {
		return `<div hidden aria-hidden="true"><a href="` + href + `" rel="nofollow" tabindex="-1" aria-hidden="true" hidden>More</a></div>`
	}
	return `<div class="ab-h1" hidden aria-hidden="true"><a href="` + href + `" rel="nofollow" tabindex="-1" aria-hidden="true">More</a></div>` +
		`<div class="ab-h2" aria-hidden="true"><a href="` + href + `" rel="nofollow" tabindex="-1" aria-hidden="true">Details</a></div>`
}

// PowPage renders the PoW page. script is the challenge script URL with its SRI; hp is the
// honeypot anchor markup (Anchors, may be empty).
func PowPage(nonce string, b PowBoot, script, scriptSRI, hp string) string {
	var sb strings.Builder
	sb.Grow(2600)
	sb.WriteString(head("Checking your browser", nonce))
	sb.WriteString(`<main><h1>Checking your browser&hellip;</h1><p id="ab-status" role="status" aria-live="polite">This usually takes a moment. You will be redirected automatically.</p>` +
		`<div class="bar" aria-hidden="true"><i></i></div>` +
		`<noscript><p>JavaScript is required to complete this check. Please enable it and reload the page.</p></noscript></main>`)
	sb.WriteString(hp)
	sb.WriteString(boot(b))
	sb.WriteString(`<script nonce="` + nonce + `" src="` + script + `" integrity="` + scriptSRI + `" crossorigin="anonymous" defer></script></body></html>`)
	return sb.String()
}

// PuzzlePage renders the puzzle page: a keyboard-operable slider (the client
// script wires it to the piece), a hidden honeypot field and the accessible
// "another check instead" link.
func PuzzlePage(nonce string, b PuzzleBoot, script, scriptSRI, hp string) string {
	var sb strings.Builder
	sb.Grow(3200)
	sb.WriteString(head("Verify you are human", nonce))
	sb.WriteString(`<main><h1>Slide the piece into the gap</h1><p id="ab-status" role="status" aria-live="polite">Use the slider (arrow keys work too) to move the piece into the gap.</p>` +
		`<div class="pz" id="ab-pz"><img src="` + b.Img + `" width="` + itoa(b.W) + `" height="` + itoa(b.H) + `" alt="Puzzle background with a gap">` +
		`<img id="ab-piece" src="` + b.Piece + `" width="` + itoa(b.PW) + `" height="` + itoa(b.PW) + `" alt="Puzzle piece"></div>` +
		`<label for="ab-slider">Piece position</label><input id="ab-slider" type="range" min="0" max="` + itoa(b.Max) + `" value="0" step="1">` +
		`<div class="hp" aria-hidden="true"><label>Leave empty<input type="text" name="` + b.HP + `" tabindex="-1" autocomplete="off"></label></div>` +
		`<p><a id="ab-alt" href="` + b.Alt + `">Do another check instead</a></p>` +
		`<noscript><p>JavaScript is required for the slider. <a href="` + b.Alt + `">Do another check instead</a>.</p></noscript></main>`)
	sb.WriteString(hp)
	sb.WriteString(boot(b))
	sb.WriteString(`<script nonce="` + nonce + `" src="` + script + `" integrity="` + scriptSRI + `" crossorigin="anonymous" defer></script></body></html>`)
	return sb.String()
}

// UnavailablePage is the neutral page served when the challenge bundle is missing.
func UnavailablePage(nonce string) string {
	return head("Check unavailable", nonce) + `<main><h1>This check is temporarily unavailable</h1><p>Please try again in a few minutes.</p></main></body></html>`
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
