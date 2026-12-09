// Command m3-pat is the test-issuer helper of scripts/m3-e2e.mjs (T-041): it never talks to the network.
//
//	go run ./scripts/m3-pat gen  <keyfile>               writes a fresh RSA test key and prints the AB_PAT_ISSUERS JSON
//	go run ./scripts/m3-pat mint <keyfile> <challengeB64> prints the `Authorization` value for a WWW-Authenticate challenge
//
// Uses decision/pat/testissuer (tests only, never production).
package main

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"

	"antibot/decision/pat"
	"antibot/decision/pat/testissuer"
)

const issuerName = "issuer.e2e.example"

func load(path string) *testissuer.Issuer {
	raw, err := os.ReadFile(path)
	if err != nil {
		fatal(err)
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		fatal(fmt.Errorf("no PEM in %s", path))
	}
	k, err := x509.ParsePKCS1PrivateKey(blk.Bytes)
	if err != nil {
		fatal(err)
	}
	iss, err := testissuer.FromKey(k, issuerName)
	if err != nil {
		fatal(err)
	}
	return iss
}

func fatal(err error) { fmt.Fprintln(os.Stderr, err); os.Exit(1) }

func main() {
	if len(os.Args) < 3 {
		fatal(fmt.Errorf("usage: gen <keyfile> | mint <keyfile> <challengeB64>"))
	}
	switch os.Args[1] {
	case "gen":
		iss, err := testissuer.New(issuerName)
		if err != nil {
			fatal(err)
		}
		var _ *rsa.PrivateKey = iss.Priv
		if err := os.WriteFile(os.Args[2], pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(iss.Priv)}), 0o600); err != nil {
			fatal(err)
		}
		spki, err := pat.MarshalSPKI(&iss.Priv.PublicKey)
		if err != nil {
			fatal(err)
		}
		out, _ := json.Marshal([]map[string]string{{"name": "e2e", "issuerName": issuerName, "tokenKey": base64.RawURLEncoding.EncodeToString(spki)}})
		fmt.Println(string(out))
	case "mint":
		if len(os.Args) < 4 {
			fatal(fmt.Errorf("mint needs a challenge"))
		}
		raw, err := base64.RawURLEncoding.DecodeString(os.Args[3])
		if err != nil {
			fatal(err)
		}
		ch, err := pat.ParseTokenChallenge(raw)
		if err != nil {
			fatal(err)
		}
		tok, err := load(os.Args[2]).Issue(ch)
		if err != nil {
			fatal(err)
		}
		fmt.Printf("PrivateToken token=\"%s\"\n", base64.RawURLEncoding.EncodeToString(tok))
	default:
		fatal(fmt.Errorf("unknown command"))
	}
}
