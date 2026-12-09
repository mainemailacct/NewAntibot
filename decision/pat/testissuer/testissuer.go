// Package testissuer is an in-repo Privacy Pass issuer for tests (RFC 9578
// token type 0x0002): it runs the complete blind-RSA flow (client blind, issuer
// sign, client finalize) with RSABSSA-SHA384-PSS-Deterministic and returns a
// token for a challenge. Never use it outside tests.
package testissuer

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"

	"github.com/cloudflare/circl/blindsign/blindrsa"

	"antibot/decision/pat"
)

// Issuer is a test token issuer.
type Issuer struct {
	Priv *rsa.PrivateKey
	Info pat.Issuer
}

// New generates a 2048-bit key and an issuer named issuerName.
func New(issuerName string) (*Issuer, error) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	return FromKey(k, issuerName)
}

// FromKey wraps an existing key.
func FromKey(k *rsa.PrivateKey, issuerName string) (*Issuer, error) {
	spki, err := pat.MarshalSPKI(&k.PublicKey)
	if err != nil {
		return nil, err
	}
	info, err := pat.NewIssuer("test", issuerName, spki)
	if err != nil {
		return nil, err
	}
	return &Issuer{Priv: k, Info: info}, nil
}

// Issue returns an encoded token bound to c.
func (i *Issuer) Issue(c pat.TokenChallenge) ([]byte, error) {
	var nonce [pat.NonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	return i.IssueWithNonce(c, nonce)
}

// IssueWithNonce is Issue with a fixed nonce.
func (i *Issuer) IssueWithNonce(c pat.TokenChallenge, nonce [pat.NonceSize]byte) ([]byte, error) {
	t := pat.Token{TokenType: pat.TokenTypeBlindRSA, Nonce: nonce, ChallengeDigest: c.Digest(), TokenKeyID: sha256.Sum256(i.Info.SPKI)}
	input := t.AuthenticatorInput()
	client, err := blindrsa.NewClient(blindrsa.SHA384PSSDeterministic, &i.Priv.PublicKey)
	if err != nil {
		return nil, err
	}
	prepared, err := client.Prepare(rand.Reader, input)
	if err != nil {
		return nil, err
	}
	blinded, state, err := client.Blind(rand.Reader, prepared)
	if err != nil {
		return nil, err
	}
	blindSig, err := blindrsa.NewSigner(i.Priv).BlindSign(blinded)
	if err != nil {
		return nil, err
	}
	sig, err := client.Finalize(state, blindSig)
	if err != nil {
		return nil, err
	}
	t.Authenticator = sig
	return t.Marshal(), nil
}
