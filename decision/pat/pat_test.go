package pat_test

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"strings"
	"testing"

	"antibot/decision/pat"
	"antibot/decision/pat/testissuer"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type vec9578 struct {
	PkI            string `json:"pkI"`
	TokenChallenge string `json:"token_challenge"`
	Nonce          string `json:"nonce"`
	Token          string `json:"token"`
}

func load9578(t *testing.T) []vec9578 {
	b, err := os.ReadFile("testdata/rfc9578_type2.json")
	if err != nil {
		t.Fatal(err)
	}
	var v []vec9578
	if err := json.Unmarshal(b, &v); err != nil || len(v) != 5 {
		t.Fatal(len(v), err)
	}
	return v
}

// RFC 9578 Appendix A.2 (token type 0x0002) vectors 1-5.
func TestRFC9578Type2Vectors(t *testing.T) {
	for n, v := range load9578(t) {
		iss, err := pat.NewIssuer("rfc", "issuer.example", unhex(t, v.PkI))
		if err != nil {
			t.Fatalf("vector %d: %v", n+1, err)
		}
		chBytes := unhex(t, v.TokenChallenge)
		ch, err := pat.ParseTokenChallenge(chBytes)
		if err != nil || !bytes.Equal(ch.Marshal(), chBytes) {
			t.Fatalf("vector %d: challenge round trip: %v", n+1, err)
		}
		ch.IssuerName = "issuer.example"
		tokBytes := unhex(t, v.Token)
		tok, err := pat.ParseToken(tokBytes)
		if err != nil {
			t.Fatal(err)
		}
		if tok.ChallengeDigest != ch.Digest() {
			t.Fatalf("vector %d: challenge digest", n+1)
		}
		if tok.TokenKeyID != iss.KeyID || tok.TokenKeyID != sha256.Sum256(unhex(t, v.PkI)) {
			t.Fatalf("vector %d: token_key_id", n+1)
		}
		if !bytes.Equal(tok.Nonce[:], unhex(t, v.Nonce)) || !bytes.Equal(tok.Marshal(), tokBytes) {
			t.Fatalf("vector %d: nonce / marshal", n+1)
		}
		ver := pat.NewVerifier([]pat.Issuer{iss})
		parsed, _ := pat.ParseTokenChallenge(chBytes)
		parsed.IssuerName = iss.IssuerName
		// The vector's issuer_name is whatever it encodes; configure the issuer accordingly.
		iss.IssuerName = parsed.IssuerName
		ver = pat.NewVerifier([]pat.Issuer{iss})
		if _, err := ver.Verify(tokBytes, []pat.TokenChallenge{parsed}); err != nil {
			t.Fatalf("vector %d: verify: %v", n+1, err)
		}
		// Tampering with any part fails.
		bad := append([]byte(nil), tokBytes...)
		bad[len(bad)-1] ^= 1
		if _, err := ver.Verify(bad, []pat.TokenChallenge{parsed}); err == nil {
			t.Fatalf("vector %d: tampered authenticator verified", n+1)
		}
		bad = append([]byte(nil), tokBytes...)
		bad[5] ^= 1 // nonce
		if _, err := ver.Verify(bad, []pat.TokenChallenge{parsed}); err == nil {
			t.Fatalf("vector %d: tampered nonce verified", n+1)
		}
		other := parsed
		other.OriginInfo = "other.example"
		if _, err := ver.Verify(tokBytes, []pat.TokenChallenge{other}); err != pat.ErrWrongChallenge {
			t.Fatalf("vector %d: wrong challenge: %v", n+1, err)
		}
		if _, err := pat.NewVerifier(nil).Verify(tokBytes, []pat.TokenChallenge{parsed}); err != pat.ErrUnknownIssuer {
			t.Fatal(err)
		}
		// SPKI re-encoding reproduces the RFC pkI bytes.
		got, err := pat.MarshalSPKI(iss.Key)
		if err != nil || !bytes.Equal(got, unhex(t, v.PkI)) {
			t.Fatalf("vector %d: MarshalSPKI differs: %v", n+1, err)
		}
	}
}

// RFC 9474 Appendix A: the PSS variants (48-byte salt) verify with VerifyPSS.
func TestRFC9474Vectors(t *testing.T) {
	b, err := os.ReadFile("testdata/rfc9474.json")
	if err != nil {
		t.Fatal(err)
	}
	var vs []map[string]string
	if err := json.Unmarshal(b, &vs); err != nil || len(vs) != 4 {
		t.Fatal(len(vs), err)
	}
	for _, v := range vs {
		n := new(big.Int).SetBytes(unhex(t, v["n"]))
		e := int(new(big.Int).SetBytes(unhex(t, v["e"])).Int64())
		pub := &rsa.PublicKey{N: n, E: e}
		msg := unhex(t, v["prepared_msg"])
		sig := unhex(t, v["sig"])
		if strings.Contains(v["name"], "PSSZERO") {
			continue // salt length 0 is not a Privacy Pass type 2 variant
		}
		if err := pat.VerifyPSS(pub, msg, sig); err != nil {
			t.Errorf("%s: %v", v["name"], err)
		}
		msg[0] ^= 1
		if pat.VerifyPSS(pub, msg, sig) == nil {
			t.Errorf("%s: tampered message verified", v["name"])
		}
	}
}

func TestChallengeEncodingAndHeader(t *testing.T) {
	c := pat.TokenChallenge{TokenType: 2, IssuerName: "issuer.example", RedemptionContext: pat.RedemptionContext("tid1"), OriginInfo: "site.test"}
	got, err := pat.ParseTokenChallenge(c.Marshal())
	if err != nil || got.IssuerName != c.IssuerName || got.OriginInfo != "site.test" || !bytes.Equal(got.RedemptionContext, c.RedemptionContext) {
		t.Fatal(got, err)
	}
	// Empty context and origin are legal.
	c2 := pat.TokenChallenge{TokenType: 2, IssuerName: "i.example"}
	if g, err := pat.ParseTokenChallenge(c2.Marshal()); err != nil || len(g.RedemptionContext) != 0 || g.OriginInfo != "" {
		t.Fatal(g, err)
	}
	for _, bad := range [][]byte{nil, {0, 2}, {0, 2, 0, 0}, c.Marshal()[:10], append(c.Marshal(), 0), {0, 2, 0, 1, 'a', 5, 1, 2, 3, 4, 5, 0, 0}} {
		if _, err := pat.ParseTokenChallenge(bad); err == nil {
			t.Fatalf("accepted %x", bad)
		}
	}
	h := pat.WWWAuthenticate(c, []byte{1, 2, 3}, 600)
	want := `PrivateToken challenge="` + base64.RawURLEncoding.EncodeToString(c.Marshal()) + `", token-key="AQID", max-age=600`
	if h != want {
		t.Fatalf("%s", h)
	}
	if h := pat.WWWAuthenticate(c, nil, 0); strings.Contains(h, "token-key") || strings.Contains(h, "max-age") {
		t.Fatal(h)
	}
}

func TestParseAuthorization(t *testing.T) {
	a := base64.RawURLEncoding.EncodeToString([]byte("aaa"))
	b := base64.URLEncoding.EncodeToString([]byte("bbbb")) // padded form is tolerated
	got := pat.ParseAuthorization(`PrivateToken token="` + a + `", PrivateToken token=` + b)
	if len(got) != 2 || string(got[0]) != "aaa" || string(got[1]) != "bbbb" {
		t.Fatalf("%q", got)
	}
	if len(pat.ParseAuthorization("Bearer xyz")) != 0 || len(pat.ParseAuthorization(`PrivateToken token="!!!"`)) != 0 {
		t.Fatal("garbage accepted")
	}
}

func TestTestIssuerFlow(t *testing.T) {
	iss, err := testissuer.New("issuer.example")
	if err != nil {
		t.Fatal(err)
	}
	ver := pat.NewVerifier([]pat.Issuer{iss.Info})
	ch := iss.Info.Challenge(pat.RedemptionContext("ticket-1"), "site.test")
	tok, err := iss.Issue(ch)
	if err != nil {
		t.Fatal(err)
	}
	auth := `PrivateToken token="` + base64.RawURLEncoding.EncodeToString(tok) + `"`
	res, err := ver.VerifyAuthorization(auth, []pat.TokenChallenge{ch})
	if err != nil || res.Issuer.IssuerName != "issuer.example" {
		t.Fatal(res, err)
	}
	// Bound to the ticket: another ticket's challenge does not accept it.
	other := iss.Info.Challenge(pat.RedemptionContext("ticket-2"), "site.test")
	if _, err := ver.VerifyAuthorization(auth, []pat.TokenChallenge{other}); err != pat.ErrWrongChallenge {
		t.Fatal(err)
	}
	// A token from another issuer key is unknown.
	iss2, _ := testissuer.New("issuer.example")
	tok2, _ := iss2.Issue(ch)
	if _, err := ver.Verify(tok2, []pat.TokenChallenge{ch}); err != pat.ErrUnknownIssuer {
		t.Fatal(err)
	}
	// Same key id but forged authenticator.
	forged, _ := pat.ParseToken(tok)
	forged.Authenticator = make([]byte, pat.AuthenticatorSize)
	if _, err := ver.Verify(forged.Marshal(), []pat.TokenChallenge{ch}); err != pat.ErrBadSignature {
		t.Fatal(err)
	}
	if _, err := ver.VerifyAuthorization("Basic abc", nil); err != pat.ErrNoToken {
		t.Fatal(err)
	}
}

func TestParseIssuers(t *testing.T) {
	iss, _ := testissuer.New("issuer.example")
	cfg, _ := json.Marshal([]map[string]string{{"name": "t", "issuerName": "issuer.example", "tokenKey": base64.RawURLEncoding.EncodeToString(iss.Info.SPKI)}})
	got, err := pat.ParseIssuers(string(cfg))
	if err != nil || len(got) != 1 || got[0].KeyID != iss.Info.KeyID {
		t.Fatal(got, err)
	}
	if g, err := pat.ParseIssuers(""); err != nil || g != nil {
		t.Fatal("empty config is no issuers")
	}
	for _, bad := range []string{`not json`, `[{"name":"x","issuerName":"i","tokenKey":"AAAA"}]`, `[{"name":"x","issuerName":"","tokenKey":"AAAA"}]`} {
		if _, err := pat.ParseIssuers(bad); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}
