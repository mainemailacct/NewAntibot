import { hotp, base32Decode, stepOf } from "../src/lib/totp.js";

/** Random private-range IP so per-IP rate limits never collide between tests. */
export const rip = (): string =>
  `10.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}.${1 + Math.floor(Math.random() * 250)}`;

/** TOTP code for `secret` at `offset` steps from now. */
export const totpAt = (secret: string, offset = 0): string =>
  hotp(base32Decode(secret), stepOf(Date.now()) + offset);
