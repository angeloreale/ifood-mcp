/**
 * Checkout approval PIN, stored as a salted scrypt hash.
 *
 * CHECKOUT_APPROVAL_PIN_HASH=scrypt$15$8$1$<salt>$<hash>  (preferred)
 * CHECKOUT_APPROVAL_PIN=<plain PIN>                        (legacy, warns)
 *
 * With the hash, reading .env does not reveal the PIN. Generate it with
 * `npm run pin:set` (asks for the PIN without echoing it).
 */

import { randomBytes, scryptSync, timingSafeEqual } from "crypto";

export const MIN_PIN_LENGTH = 6;

const KEY_LEN = 32;
const DEFAULT_LOG_N = 15;
const R = 8;
const P = 1;

function scrypt(pin: string, salt: Buffer, logN: number, r: number, p: number): Buffer {
  return scryptSync(pin.normalize("NFKC"), salt, KEY_LEN, { N: 1 << logN, r, p, maxmem: 128 * (1 << logN) * r * 2 });
}

/** Hash a PIN into the CHECKOUT_APPROVAL_PIN_HASH format. */
export function hashPin(pin: string): string {
  if (pin.length < MIN_PIN_LENGTH) throw new Error(`O PIN precisa ter pelo menos ${MIN_PIN_LENGTH} caracteres.`);
  const salt = randomBytes(16);
  const hash = scrypt(pin, salt, DEFAULT_LOG_N, R, P);
  return `scrypt$${DEFAULT_LOG_N}$${R}$${P}$${salt.toString("base64url")}$${hash.toString("base64url")}`;
}

export type PinVerifier = (pin: string) => boolean;

/** Build a verifier from a stored hash. Throws on a malformed hash (fail closed at startup). */
export function verifierFromHash(stored: string): PinVerifier {
  const m = /^scrypt\$(\d{1,2})\$(\d{1,2})\$(\d{1,2})\$([A-Za-z0-9_-]{16,})\$([A-Za-z0-9_-]{40,})$/.exec(stored.trim());
  if (!m) throw new Error("CHECKOUT_APPROVAL_PIN_HASH has an invalid format. Generate it with: npm run pin:set");
  const [logN, r, p] = [Number(m[1]), Number(m[2]), Number(m[3])];
  if (logN < 14 || logN > 20 || r < 8 || p < 1) throw new Error("CHECKOUT_APPROVAL_PIN_HASH uses parameters that are too weak.");
  const salt = Buffer.from(m[4], "base64url");
  const expected = Buffer.from(m[5], "base64url");
  if (expected.length !== KEY_LEN) throw new Error("CHECKOUT_APPROVAL_PIN_HASH has an invalid hash length.");
  return (pin: string) => {
    if (typeof pin !== "string" || pin.length === 0 || pin.length > 128) return false;
    return timingSafeEqual(scrypt(pin, salt, logN, r, p), expected);
  };
}

/** Build a verifier from a plain PIN (legacy configuration). */
export function verifierFromPlain(pin: string): PinVerifier {
  if (pin.length < MIN_PIN_LENGTH) throw new Error(`CHECKOUT_APPROVAL_PIN must be at least ${MIN_PIN_LENGTH} characters`);
  return verifierFromHash(hashPin(pin));
}

/** Read the PIN configuration from the environment. undefined = checkout disabled. */
export function pinVerifierFromEnv(env: NodeJS.ProcessEnv = process.env): PinVerifier | undefined {
  const hash = env.CHECKOUT_APPROVAL_PIN_HASH?.trim();
  const plain = env.CHECKOUT_APPROVAL_PIN?.trim();
  if (hash) {
    if (plain) console.error("[ifood-mcp] WARNING: CHECKOUT_APPROVAL_PIN is ignored because CHECKOUT_APPROVAL_PIN_HASH is set. Remove it from .env.");
    return verifierFromHash(hash);
  }
  if (plain) {
    console.error(
      "[ifood-mcp] WARNING: CHECKOUT_APPROVAL_PIN is stored in plaintext. Run `npm run pin:set` to replace it with CHECKOUT_APPROVAL_PIN_HASH."
    );
    return verifierFromPlain(plain);
  }
  return undefined;
}
