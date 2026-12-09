# botauth

Web Bot Auth verification (architecture 16.3): RFC 9421 HTTP Message Signatures, Ed25519 only, with the
`web-bot-auth` tag and the `Signature-Agent` header.

- `ParseSignatures`, `Signature.Base`, `Signature.Verify`, `Signature.CheckWebBotAuth` (tag, `created` and `keyid`
  present, `@authority` covered, `signature-agent` covered when sent, `created`/`expires` within +-60 s;
  without `expires`, `created` must be at most 60 s old). Component parameters (`;name`, `;sf`, ...) are not supported.
- `AgentHost`: sf-string, dictionary member or bare URL -> lowercase DNS name; IP literals, ports and userinfo are refused.
- `Directory`: reads `ab:botauth:dir:{host}` (JSON `{"keys":[JWK...]}`); on a miss it returns `Miss` immediately and
  fetches `https://<host>/.well-known/http-message-signatures-directory` in the background (2 s timeout, one fetch per host,
  at most 8 at a time, no redirects, 64 KB, refuses loopback/private/link-local destinations after DNS resolution). TTL = `Cache-Control`
  max-age clamped to 5 min - 24 h (default 1 h); a failed fetch is cached negatively for 5 min. `DirectoryConfig.NoFetch`
  implements `AB_BOTAUTH_FETCH=0`.
- `Sign` creates signatures for tests and the harness. Key ids are the RFC 7638 thumbprint (or `kid`) of the Ed25519 JWK.

## Tests / vectors
RFC 9421 Appendix B.1.4 (`test-key-ed25519`) and B.2.6 (Ed25519 request): the signature base is reproduced byte for
byte, the RFC signature verifies, and signing the RFC base with the RFC private key reproduces the RFC signature.
Directory tests use in-process HTTPS servers (no network). `go test -race ./decision/botauth`.
