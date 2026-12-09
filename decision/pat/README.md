# pat

Private Access Tokens / Privacy Pass (architecture 16.3).

- RFC 9577: `TokenChallenge` encode/parse/digest, `WWWAuthenticate(challenge, spki, maxAge)` builds
  `PrivateToken challenge="...", token-key="...", max-age=N`; `ParseAuthorization` reads `PrivateToken token="..."`.
- RFC 9578 token type 0x0002 (blind RSA 2048): `ParseToken`, `Verifier.Verify(token, wantChallenges)`: the token key id
  selects the issuer, the challenge digest must match a challenge the edge issued for this request, and the authenticator
  is checked with RSASSA-PSS (SHA-384, MGF1-SHA-384, 48-byte salt = RFC 9474 RSABSSA-SHA384-PSS-Deterministic, `VerifyPSS`).
  `ParseIssuers` reads `AB_PAT_ISSUERS` (`[{"name","issuerName","tokenKey": "<b64url SPKI>"}]`); `MarshalSPKI` produces the
  RFC 9578 section 8.2.2 RSASSA-PSS SubjectPublicKeyInfo. `RedemptionContext(tid)` derives the per-ticket context the edge binds
  a challenge to (so a token cannot be replayed on another ticket).
- `testissuer`: runs the full blind-RSA flow with `github.com/cloudflare/circl/blindsign/blindrsa` to mint tokens in tests.

The edge route (`GET /__ab/s/pat`, `ab:pat:{tid}`) is T-036's; it calls `Verifier.VerifyAuthorization`.

## Vectors
`testdata/rfc9578_type2.json` (RFC 9578 Appendix A.2, five vectors: key, challenge, nonce, token) and
`testdata/rfc9474.json` (RFC 9474 Appendix A, four variants). Tests check challenge round trip, challenge digest, key id,
authenticator verification, SPKI re-encoding, and tamper cases. Regenerate the JSON from the RFC text if needed (see test).
`go test ./decision/pat/...`
