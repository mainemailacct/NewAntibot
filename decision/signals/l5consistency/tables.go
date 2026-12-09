package l5consistency

import "strings"

// countryLangs lists, per ISO-3166 alpha-2 country, the ISO-639 primary
// languages a resident plausibly has in navigator.languages (official languages
// plus the large minority languages; Unicode CLDR territory language data,
// "official" and "de_facto_official" status, trimmed to > ~5 % speakers). The
// l5.lang.geo_mismatch signal is deliberately weak, so omissions only cost a
// weak point; unknown countries are neutral.
var countryLangs = map[string]string{
	"AE": "ar en hi ur", "AR": "es", "AT": "de", "AU": "en", "BD": "bn en", "BE": "nl fr de en",
	"BG": "bg", "BR": "pt", "CA": "en fr", "CH": "de fr it rm en", "CL": "es", "CN": "zh",
	"CO": "es", "CZ": "cs sk", "DE": "de tr", "DK": "da", "DZ": "ar fr", "EE": "et ru",
	"EG": "ar", "ES": "es ca eu gl", "FI": "fi sv", "FR": "fr", "GB": "en cy gd", "GR": "el",
	"HK": "zh en", "HR": "hr", "HU": "hu", "ID": "id jv", "IE": "en ga", "IL": "he ar en",
	"IN": "hi en bn ta te mr gu kn ml pa ur", "IT": "it", "JP": "ja", "KE": "en sw", "KR": "ko",
	"LT": "lt ru pl", "LU": "lb fr de", "LV": "lv ru", "MA": "ar fr", "MX": "es", "MY": "ms en zh ta",
	"NG": "en ha yo ig", "NL": "nl fy en", "NO": "nb nn no", "NZ": "en mi", "PE": "es qu",
	"PH": "en fil tl", "PK": "ur en pa", "PL": "pl", "PT": "pt", "RO": "ro hu", "RS": "sr",
	"RU": "ru", "SA": "ar", "SE": "sv fi", "SG": "en zh ms ta", "SI": "sl", "SK": "sk hu",
	"TH": "th", "TN": "ar fr", "TR": "tr ku", "TW": "zh", "UA": "uk ru", "US": "en es",
	"VE": "es", "VN": "vi", "ZA": "en af zu xh",
}

// countryHasLang reports whether lang is plausible in country; ok is false for
// countries missing from the table (neutral).
func countryHasLang(country, lang string) (has, ok bool) {
	set, found := countryLangs[country]
	if !found {
		return false, false
	}
	for len(set) > 0 {
		var w string
		w, set, _ = strings.Cut(set, " ")
		if w == lang {
			return true, true
		}
	}
	return false, true
}
