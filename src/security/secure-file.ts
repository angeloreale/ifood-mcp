/**
 * Encrypted-at-rest JSON file (AES-256-GCM, key derived with scrypt).
 *
 * Used by stdio mode to keep refreshed iFood tokens across restarts without
 * ever writing them in plaintext. The file is created 0600 inside a 0700
 * directory and written atomically (temp file + rename, never following a
 * pre-existing symlink).
 *
 * The encryption key comes from IFOOD_TOKEN_ENCRYPTION_KEY. Keep that key
 * somewhere other than the token file (e.g. your MCP client config or a
 * secret manager) — encryption only helps if the key isn't next to the data.
 */

import { createCipheriv, createDecipheriv, randomBytes, randomUUID, scryptSync } from "crypto";
import { promises as fs } from "fs";
import { dirname } from "path";

type Envelope = { v: 1; alg: "A256GCM-scrypt"; salt: string; iv: string; tag: string; data: string };

export const MIN_KEY_LENGTH = 32;

function deriveKey(secret: string, salt: Buffer): Buffer {
  return scryptSync(secret, salt, 32, { N: 1 << 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
}

export function encryptJson(value: unknown, secret: string): string {
  if (secret.length < MIN_KEY_LENGTH) throw new Error(`encryption key must be at least ${MIN_KEY_LENGTH} chars`);
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", deriveKey(secret, salt), iv);
  const data = Buffer.concat([cipher.update(JSON.stringify(value), "utf8"), cipher.final()]);
  const env: Envelope = {
    v: 1,
    alg: "A256GCM-scrypt",
    salt: salt.toString("base64"),
    iv: iv.toString("base64"),
    tag: cipher.getAuthTag().toString("base64"),
    data: data.toString("base64"),
  };
  return JSON.stringify(env);
}

export function decryptJson<T>(text: string, secret: string): T {
  const env = JSON.parse(text) as Envelope;
  if (env.v !== 1 || env.alg !== "A256GCM-scrypt") throw new Error("unsupported token file format");
  const decipher = createDecipheriv(
    "aes-256-gcm",
    deriveKey(secret, Buffer.from(env.salt, "base64")),
    Buffer.from(env.iv, "base64")
  );
  decipher.setAuthTag(Buffer.from(env.tag, "base64"));
  const plain = Buffer.concat([decipher.update(Buffer.from(env.data, "base64")), decipher.final()]);
  return JSON.parse(plain.toString("utf8")) as T;
}

export class EncryptedJsonFile<T> {
  constructor(
    private readonly path: string,
    private readonly secret: string
  ) {
    if (secret.length < MIN_KEY_LENGTH) {
      throw new Error(`IFOOD_TOKEN_ENCRYPTION_KEY must be at least ${MIN_KEY_LENGTH} characters`);
    }
  }

  async read(): Promise<T | null> {
    let text: string;
    try {
      text = await fs.readFile(this.path, "utf8");
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") return null;
      throw e;
    }
    try {
      return decryptJson<T>(text, this.secret);
    } catch {
      // wrong key or tampered file — treat as absent, never crash or leak
      console.error(`[ifood-mcp] could not decrypt ${this.path} (wrong key or corrupted); ignoring it`);
      return null;
    }
  }

  async write(value: T): Promise<void> {
    await fs.mkdir(dirname(this.path), { recursive: true, mode: 0o700 });
    const tmp = `${this.path}.tmp-${process.pid}-${randomUUID()}`;
    const handle = await fs.open(tmp, "wx", 0o600);
    try {
      await handle.writeFile(encryptJson(value, this.secret));
      await handle.close();
      await fs.rename(tmp, this.path);
    } finally {
      await handle.close().catch(() => undefined);
      await fs.unlink(tmp).catch(() => undefined);
    }
  }
}
