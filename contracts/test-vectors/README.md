# Test vectors

Shared by the Go and TypeScript test suites (`internal/contract`, `contracts/ts/test`). Files marked *generated* come from
`node contracts/ts/scripts/gen-m3-vectors.mjs` (Node crypto / WebCrypto, independent of the code under test); regenerating
re-rolls the device-key pair and its signatures, so only do it deliberately.

| File | Content |
|---|---|
| `iphash.json`, `device-hash.json`, `sensor-envelope.json`, `sensor-mode.json` | M1/M2 vectors |
| `pow.json` *(generated)* | SHA-256 and Argon2id PoW cases (seed, nonce, bits, ok, zero bits; boundary bits), `bitsFor` table. Seeds are base64url of 16 raw bytes and the hash input uses the **decoded** bytes; the nonce is a little-endian uint64, wire form = its 8 bytes as 16 hex chars |
| `tokens.json` *(generated)* | PoW ticket (`ab-pow-t1|`), click id (`ab-cid-1|`), honeypot token (`ab-hp-1|`) incl. forged / tampered / malformed cases |
| `device-key.json` *(generated)* | JWK, RFC 7638 thumbprint input, thumbprint, kid, tid, P1363 signature, valid/invalid verify cases and `key_status` cases |
| `challenge-ladder.json` | `resolveChallengeLadder(mode, challengeType, interactiveEnabled)` table |
