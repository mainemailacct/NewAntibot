import { hash, verify } from "@node-rs/argon2";

// @node-rs/argon2 defaults to Argon2id; parameters follow the OWASP minimum (19 MiB, t=2, p=1).
const OPTS = { memoryCost: 19456, timeCost: 2, parallelism: 1 } as const;

/** Hash a password with argon2id. */
export const hashPassword = (pw: string): Promise<string> => hash(pw, OPTS);

let dummy: Promise<string> | undefined;

/**
 * Verify a password. When there is no stored hash, verifies against a dummy hash so the
 * response time does not reveal whether the account exists.
 */
export async function verifyPassword(stored: string | null, pw: string): Promise<boolean> {
  if (stored === null) {
    dummy ??= hashPassword("antibot-dummy-password");
    await verify(await dummy, pw).catch(() => false);
    return false;
  }
  return verify(stored, pw).catch(() => false);
}
