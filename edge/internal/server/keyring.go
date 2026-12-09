package server

import (
	"errors"
	"os"
	"time"

	"antibot/internal/contract"
)

// AB_TOKEN_KEY rotation (T-055, architecture 17.7). While AB_TOKEN_KEY_PREV is set (at least 16 bytes), everything the
// edge VERIFIES is also accepted when it was signed with the previous key; everything it SIGNS uses the current key.
// Operators run a dual-key window at least as long as the longest-lived token (device cookie: 1 year; click id:
// 7 days; sensor / PoW tickets: minutes), then unset AB_TOKEN_KEY_PREV. The previous key is read from the environment here
// (Options.PrevTokenKey overrides it); config.Config.PrevTokenKey (validated at start) takes precedence over the raw env.
const prevTokenKeyEnv = "AB_TOKEN_KEY_PREV"

func prevTokenKey(o Options) []byte {
	if len(o.PrevTokenKey) >= 16 {
		return o.PrevTokenKey
	}
	if o.Config != nil && len(o.Config.PrevTokenKey) >= 16 {
		return o.Config.PrevTokenKey
	}
	if v := os.Getenv(prevTokenKeyEnv); len(v) >= 16 {
		return []byte(v)
	}
	return nil
}

// tokenKeys returns the current token key followed by the previous one (rotation window), if any.
func (h *Handler) tokenKeys() [][]byte {
	if len(h.prevKey) == 0 {
		return [][]byte{h.cfg.TokenKey}
	}
	return [][]byte{h.cfg.TokenKey, h.prevKey}
}

// verifyTicket is contract.VerifyTicket across the rotation window. A ticket with a valid signature under either key
// is authentic (it may still be expired); only signature / format failures move on to the next key.
func (h *Handler) verifyTicket(ticket string, now time.Time) (contract.Ticket, error) {
	var t contract.Ticket
	var err error
	for _, k := range h.tokenKeys() {
		if t, err = contract.VerifyTicket(k, ticket, now); err == nil || errors.Is(err, contract.ErrTicketExpired) {
			return t, err
		}
	}
	return t, err
}

// verifyPowTicket is contract.VerifyPowTicket across the rotation window.
func (h *Handler) verifyPowTicket(ticket string, now time.Time) (contract.PowTicket, error) {
	var t contract.PowTicket
	var err error
	for _, k := range h.tokenKeys() {
		if t, err = contract.VerifyPowTicket(k, ticket, now); err == nil || errors.Is(err, contract.ErrTicketExpired) {
			return t, err
		}
	}
	return t, err
}

// verifyCID is contract.VerifyCID across the rotation window.
func (h *Handler) verifyCID(cid string) (string, error) {
	var rid string
	var err error
	for _, k := range h.tokenKeys() {
		if rid, err = contract.VerifyCID(k, cid); err == nil {
			return rid, nil
		}
	}
	return "", err
}

// verifyHoneypotToken is contract.VerifyHoneypotToken across the rotation window.
func (h *Handler) verifyHoneypotToken(tok string) (contract.HoneypotToken, error) {
	var t contract.HoneypotToken
	var err error
	for _, k := range h.tokenKeys() {
		if t, err = contract.VerifyHoneypotToken(k, tok); err == nil {
			return t, nil
		}
	}
	return t, err
}

// openSensorEnvelope opens an encrypted sensor envelope with the key derived from either token key.
func (h *Handler) openSensorEnvelope(tid string, env contract.SensorEnvelope) ([]byte, error) {
	var pt []byte
	var err error
	for _, k := range h.tokenKeys() {
		if pt, err = contract.OpenEnvelope(contract.DeriveSensorKey(k, tid), tid, env); err == nil {
			return pt, nil
		}
	}
	return nil, err
}
