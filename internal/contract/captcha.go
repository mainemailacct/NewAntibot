package contract

import (
	"encoding/json"
	"time"
)

// External CAPTCHA contract constants (architecture 18.2).
const (
	// CaptchaPagePath is GET /__ab/c/k?t=<ticket> (provider page); CaptchaVerifyPath is POST /__ab/c/captcha.
	CaptchaPagePath   = "/__ab/c/k"
	CaptchaVerifyPath = "/__ab/c/captcha"

	captchaTicketMAC = "ab-cap-t1|"

	// CaptchaTicketTTL and CaptchaSnapshotTTL bound how long a visitor has to solve the provider widget.
	CaptchaTicketTTL   = 300 * time.Second
	CaptchaSnapshotTTL = 300 * time.Second
)

// CapTicket is the JSON part of a captcha ticket: the PoW ticket format with domain "ab-cap-t1|".
type CapTicket struct {
	CID  string `json:"cid"`  // 16 random bytes, base64url
	RID  string `json:"rid"`  // request id
	LID  string `json:"lid"`  // link id
	IPH  string `json:"iph"`  // ipHash at issue time
	Exp  int64  `json:"exp"`  // unix seconds (issue + 300 s)
	Prov string `json:"prov"` // provider of the org at issue time
}

// SignCapTicket returns base64url(json) + "." + base64url(HMAC-SHA256(tokenKey, "ab-cap-t1|" + json)).
func SignCapTicket(tokenKey []byte, t CapTicket) (string, error) {
	j, err := json.Marshal(t)
	if err != nil {
		return "", err
	}
	return signToken(tokenKey, captchaTicketMAC, j), nil
}

// VerifyCapTicket checks signature and expiry (now). An expired ticket is returned together with ErrTicketExpired.
func VerifyCapTicket(tokenKey []byte, ticket string, now time.Time) (CapTicket, error) {
	var t CapTicket
	j, err := openToken(tokenKey, captchaTicketMAC, ticket)
	if err != nil {
		return t, err
	}
	if err := json.Unmarshal(j, &t); err != nil || t.CID == "" || t.Prov == "" {
		return CapTicket{}, ErrTicketFormat
	}
	if now.Unix() >= t.Exp {
		return t, ErrTicketExpired
	}
	return t, nil
}

// CapKey returns ab:cap:{cid} (STRING JSON PowSnapshot fields, GETDEL, TTL 300 s).
func CapKey(cid string) string { return "ab:cap:" + cid }
