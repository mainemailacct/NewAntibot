package challenge

import (
	"encoding/json"
	"html"
	"net/url"
	"strings"
)

// CaptchaBoot is the data block of the provider page (read by the page's own inline script).
type CaptchaBoot struct {
	T    string `json:"t"`             // captcha ticket (sent back as verify "t")
	V    string `json:"v"`             // verify endpoint (POST {v:1,t,token})
	Prov string `json:"prov"`          // provider
	Site string `json:"site"`          // site key (also in the widget markup)
	Alt  string `json:"alt,omitempty"` // accessible alternative: extra PoW round (page URL)
}

// Provider script and CSP origins (architecture 18.2).
const (
	provTurnstile   = "turnstile"
	provHCaptcha    = "hcaptcha"
	provRecaptchaV2 = "recaptcha_v2"
	provRecaptchaV3 = "recaptcha_v3"
)

// CaptchaCSP returns the challenge page CSP extended with only the chosen provider's origins.
func CaptchaCSP(nonce, provider string) string {
	var script, connect, style, frame string
	switch provider {
	case provTurnstile:
		script, connect, frame = " https://challenges.cloudflare.com", " https://challenges.cloudflare.com", "; frame-src https://challenges.cloudflare.com"
	case provHCaptcha:
		o := " https://hcaptcha.com https://*.hcaptcha.com"
		script, connect, style, frame = o, o, o, "; frame-src https://hcaptcha.com https://*.hcaptcha.com"
	case provRecaptchaV2, provRecaptchaV3:
		script, frame = " https://www.google.com/recaptcha/ https://www.gstatic.com/recaptcha/", "; frame-src https://www.google.com/recaptcha/ https://recaptcha.google.com/recaptcha/"
	}
	return "default-src 'none'; script-src 'nonce-" + nonce + "'" + script + "; worker-src 'self'; connect-src 'self'" + connect +
		"; img-src 'self'; style-src 'nonce-" + nonce + "'" + style + "; base-uri 'none'; form-action 'none'; frame-ancestors 'none'" + frame
}

func scriptSrc(provider, siteKey string) string {
	switch provider {
	case provTurnstile:
		return "https://challenges.cloudflare.com/turnstile/v0/api.js"
	case provHCaptcha:
		return "https://js.hcaptcha.com/1/api.js"
	case provRecaptchaV3:
		return "https://www.google.com/recaptcha/api.js?render=" + url.QueryEscape(siteKey)
	}
	return "https://www.google.com/recaptcha/api.js"
}

// captchaJS completes the check: the provider callback posts the token, the answer {u} is followed.
// It reads only the JSON data block; the site key and ticket never appear in script text.
const captchaJS = `(function(){var b=JSON.parse(document.getElementById("` + BootID + `").textContent),s=document.getElementById("ab-status"),done=false;` +
	`function say(t){if(s)s.textContent=t}` +
	`function post(tok){if(done)return;done=true;say("Verifying…");` +
	`fetch(b.v,{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/json"},body:JSON.stringify({v:1,t:b.t,token:tok})})` +
	`.then(function(r){return r.json()}).then(function(j){if(j&&typeof j.u==="string"){location.replace(j.u)}else{say("Verification failed. Please reload the page.")}})` +
	`.catch(function(){done=false;say("Network error. Please try again.")})}` +
	`window.abDone=post;window.abExpired=function(){done=false;say("The check expired. Please complete it again.")};` +
	`window.abError=function(){say("The check could not load. Use the link below to do another check instead.")};` +
	`if(b.prov==="recaptcha_v3"){var n=0;(function go(){if(window.grecaptcha&&grecaptcha.ready){grecaptcha.ready(function(){grecaptcha.execute(b.site,{action:"ab_challenge"}).then(post,window.abError)})}else if(n++<100){setTimeout(go,100)}else{window.abError()}})()}` +
	`})();`

// CaptchaPage renders the provider page (architecture 18.2): neutral, noindex, visible "Checking your browser…",
// the provider widget and an accessible fallback link to an extra PoW round (alt may be empty).
func CaptchaPage(nonce string, b CaptchaBoot, hp string) string {
	var sb strings.Builder
	sb.Grow(3000)
	sb.WriteString(head("Checking your browser", nonce))
	sb.WriteString(`<main><h1>Checking your browser&hellip;</h1><p id="ab-status" role="status" aria-live="polite">Please complete the check below. You will be redirected automatically.</p>`)
	site := html.EscapeString(b.Site)
	switch b.Prov {
	case provTurnstile:
		sb.WriteString(`<div class="cf-turnstile" data-sitekey="` + site + `" data-action="ab_challenge" data-callback="abDone" data-expired-callback="abExpired" data-error-callback="abError"></div>`)
	case provHCaptcha:
		sb.WriteString(`<div class="h-captcha" data-sitekey="` + site + `" data-callback="abDone" data-expired-callback="abExpired" data-error-callback="abError"></div>`)
	case provRecaptchaV2:
		sb.WriteString(`<div class="g-recaptcha" data-sitekey="` + site + `" data-callback="abDone" data-expired-callback="abExpired" data-error-callback="abError"></div>`)
	default: // recaptcha_v3: invisible, executed by the page script
		sb.WriteString(`<div class="bar" aria-hidden="true"><i></i></div>`)
	}
	if b.Alt != "" {
		sb.WriteString(`<p><a id="ab-alt" href="` + html.EscapeString(b.Alt) + `">Do another check instead</a></p>`)
	}
	sb.WriteString(`<noscript><p>JavaScript is required to complete this check.`)
	if b.Alt != "" {
		sb.WriteString(` <a href="` + html.EscapeString(b.Alt) + `">Do another check instead</a>.`)
	}
	sb.WriteString(`</p></noscript></main>`)
	sb.WriteString(hp)
	bj, _ := json.Marshal(b)
	sb.WriteString(`<script id="` + BootID + `" type="application/json">` + string(bj) + `</script>`)
	sb.WriteString(`<script nonce="` + nonce + `">` + captchaJS + `</script>`)
	sb.WriteString(`<script nonce="` + nonce + `" src="` + scriptSrc(b.Prov, b.Site) + `" async defer></script></body></html>`)
	return sb.String()
}
