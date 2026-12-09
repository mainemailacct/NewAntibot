package server

import (
	"testing"
	"time"

	"antibot/edge/internal/config"
	"antibot/internal/contract"
)

var (
	oldKey = []byte("old-token-key-0123456789abcdef")
	newKey = []byte("new-token-key-fedcba9876543210")
)

func ringHandler(cur, prev []byte) *Handler {
	return &Handler{cfg: &config.Config{TokenKey: cur}, prevKey: prev, sig: signer{key: cur, prev: prev}}
}

// T-055: during a rotation window tokens signed with the previous AB_TOKEN_KEY keep verifying; after it they do not;
// everything new is signed with the current key.
func TestTokenKeyRotationWindow(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	tk := contract.Ticket{RID: "r1", LID: "l1", TID: "t1", Exp: now.Add(time.Minute).Unix()}
	oldTicket, err := contract.SignTicket(oldKey, tk)
	if err != nil {
		t.Fatal(err)
	}
	expired, _ := contract.SignTicket(oldKey, contract.Ticket{RID: "r1", LID: "l1", TID: "t1", Exp: now.Add(-time.Minute).Unix()})
	pow, _ := contract.SignPowTicket(oldKey, contract.PowTicket{CID: "c1", Seed: "s1", Exp: now.Add(time.Minute).Unix()})
	cid := contract.SignCID(oldKey, "rid-9")
	hp, _ := contract.SignHoneypotToken(oldKey, contract.HoneypotToken{RID: "r1", IPH: "i", TS: now.Unix()})
	oldSigner := signer{key: oldKey}
	dev, clr := oldSigner.newDeviceID(), oldSigner.newClearance("iph", "dev", "", now)

	rot := ringHandler(newKey, oldKey) // window open
	if got, err := rot.verifyTicket(oldTicket, now); err != nil || got.RID != "r1" {
		t.Errorf("old ticket in window: %v %v", got, err)
	}
	if _, err := rot.verifyTicket(expired, now); err == nil || err.Error() != contract.ErrTicketExpired.Error() {
		t.Errorf("expired old ticket must report expiry, got %v", err)
	}
	if _, err := rot.verifyPowTicket(pow, now); err != nil {
		t.Errorf("old pow ticket: %v", err)
	}
	if rid, err := rot.verifyCID(cid); err != nil || rid != "rid-9" {
		t.Errorf("old click id: %q %v", rid, err)
	}
	if _, err := rot.verifyHoneypotToken(hp); err != nil {
		t.Errorf("old honeypot token: %v", err)
	}
	if !rot.sig.validDeviceID(dev) {
		t.Error("device cookie minted under the old key must stay valid")
	}
	if rot.sig.checkClearance(clr, "iph", "dev", now) != "valid" {
		t.Error("old clearance cookie")
	}
	// New material is signed with the current key only.
	nt, _ := contract.SignTicket(newKey, tk)
	if _, err := rot.verifyTicket(nt, now); err != nil {
		t.Errorf("new ticket: %v", err)
	}
	if rot.decoyRefMAC("a", "b") != ringHandler(newKey, nil).decoyRefMAC("a", "b") {
		t.Error("decoy reference MAC uses the current key")
	}
	if !rot.decoyRefOK("a", "b", ringHandler(oldKey, nil).decoyRefMAC("a", "b")) {
		t.Error("decoy reference issued under the old key must verify in the window")
	}

	// Window closed: old material is rejected.
	closed := ringHandler(newKey, nil)
	if _, err := closed.verifyTicket(oldTicket, now); err == nil {
		t.Error("old ticket must be rejected after the window")
	}
	if _, err := closed.verifyPowTicket(pow, now); err == nil {
		t.Error("old pow ticket")
	}
	if _, err := closed.verifyCID(cid); err == nil {
		t.Error("old click id")
	}
	if _, err := closed.verifyHoneypotToken(hp); err == nil {
		t.Error("old honeypot token")
	}
	if closed.sig.validDeviceID(dev) || closed.sig.checkClearance(clr, "iph", "dev", now) == "valid" {
		t.Error("old cookies must be rejected after the window")
	}
	if closed.decoyRefOK("a", "b", ringHandler(oldKey, nil).decoyRefMAC("a", "b")) {
		t.Error("old decoy reference after the window")
	}
}

func TestPrevTokenKeyFromEnv(t *testing.T) {
	t.Setenv(prevTokenKeyEnv, string(oldKey))
	if got := prevTokenKey(Options{}); string(got) != string(oldKey) {
		t.Fatalf("env: %q", got)
	}
	t.Setenv(prevTokenKeyEnv, "short")
	if prevTokenKey(Options{}) != nil {
		t.Fatal("a key shorter than 16 bytes must be ignored")
	}
	if got := prevTokenKey(Options{PrevTokenKey: newKey}); string(got) != string(newKey) {
		t.Fatal("option wins")
	}
}

func TestPrevTokenKeyFromConfig(t *testing.T) {
	cfg := &config.Config{PrevTokenKey: oldKey}
	if got := prevTokenKey(Options{Config: cfg}); string(got) != string(oldKey) {
		t.Fatalf("config: %q", got)
	}
	if got := prevTokenKey(Options{Config: cfg, PrevTokenKey: newKey}); string(got) != string(newKey) {
		t.Fatal("option wins over config")
	}
}
