package l2http

import "strings"

type uaTool struct {
	tok      string
	prefix   bool // match only at the start of the UA
	exact    bool // UA must equal tok (case-insensitive)
	headless bool
}

// Unambiguous automation-tool user agents (lowercase tokens).
var uaTools = []uaTool{
	{tok: "curl/"}, {tok: "libcurl"}, {tok: "wget"}, {tok: "python-requests"}, {tok: "python-urllib"},
	{tok: "python-httpx"}, {tok: "httpx/"}, {tok: "aiohttp"}, {tok: "urllib3"}, {tok: "pycurl"},
	{tok: "go-http-client"}, {tok: "okhttp"}, {tok: "java/", prefix: true}, {tok: "apache-httpclient"},
	{tok: "apache httpclient"}, {tok: "jakarta commons"}, {tok: "axios/"}, {tok: "node-fetch"}, {tok: "undici"},
	{tok: "got (", prefix: true}, {tok: "got/", prefix: true}, {tok: "node", exact: true},
	{tok: "postmanruntime"}, {tok: "insomnia"}, {tok: "scrapy"}, {tok: "httpie"},
	{tok: "headlesschrome", headless: true}, {tok: "phantomjs", headless: true},
	{tok: "libwww-perl"}, {tok: "lwp::simple"}, {tok: "mechanize"}, {tok: "httrack"}, {tok: "zgrab"},
	{tok: "nuclei"}, {tok: "masscan"}, {tok: "nmap scripting engine"}, {tok: "sqlmap"}, {tok: "nikto"},
	{tok: "ruby", prefix: true}, {tok: "php/", prefix: true}, {tok: "guzzlehttp"}, {tok: "reqwest"},
	{tok: "restsharp"}, {tok: "aria2"}, {tok: "k6/", prefix: true}, {tok: "vegeta"}, {tok: "apachebench"},
	{tok: "dart:io"}, {tok: "deno/", prefix: true}, {tok: "bun/", prefix: true}, {tok: "colly"},
}

// Declared crawlers / link previews: handled by L1 agent verification, so the
// automation-tool veto must never fire for them.
var knownCrawlers = []string{
	"googlebot", "google-inspectiontool", "storebot-google", "bingbot", "bingpreview", "msnbot",
	"facebookexternalhit", "facebot", "slackbot", "slack-imgproxy", "telegrambot", "twitterbot", "whatsapp",
	"discordbot", "linkedinbot", "applebot", "yandex", "baiduspider", "duckduckbot", "pinterest",
	"embedly", "skypeuripreview", "redditbot", "vkshare", "mastodon", "iframely", "tumblr",
	"google-safety", "google-safebrowsing", "safebrowsing",
}

// matchTool returns the matched tool token and whether it implies a headless
// browser. ok is false for browsers, crawlers and unknown UAs.
func matchTool(ua, lower string) (tok string, headless, ok bool) {
	if strings.TrimSpace(ua) == "" {
		return "empty", false, true
	}
	for _, c := range knownCrawlers {
		if strings.Contains(lower, c) {
			return "", false, false
		}
	}
	for i := range uaTools {
		t := &uaTools[i]
		switch {
		case t.exact:
			if strings.EqualFold(strings.TrimSpace(ua), t.tok) {
				return t.tok, t.headless, true
			}
		case t.prefix:
			if strings.HasPrefix(lower, t.tok) {
				return t.tok, t.headless, true
			}
		default:
			if strings.Contains(lower, t.tok) {
				return t.tok, t.headless, true
			}
		}
	}
	return "", false, false
}
