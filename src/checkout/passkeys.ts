/**
 * Passkeys (WebAuthn) for approving purchases with Face ID / Touch ID.
 *
 * Rules:
 *   - Every ceremony requires user verification (biometrics or device code).
 *   - An approval challenge is bound to one approval id and used once.
 *   - The FIRST passkey can be registered with the approval PIN. Every later
 *     one needs a passkey that is already registered: once you have one,
 *     knowing the PIN is not enough to add another or to approve a purchase.
 *   - Passkeys are stored in a 0600 file (public keys only, nothing secret).
 *     A corrupted file stops the server instead of silently falling back to PIN.
 *   - To start over (lost phone): stop the server and delete the file.
 */

import { randomBytes } from "crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "fs";
import { homedir } from "os";
import { dirname, join } from "path";

import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type AuthenticatorTransportFuture,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  type RegistrationResponseJSON,
} from "@simplewebauthn/server";

export type StoredPasskey = {
  id: string; // credential id, base64url
  publicKey: string; // COSE public key, base64url
  counter: number;
  transports?: AuthenticatorTransportFuture[];
  label: string;
  createdAt: string;
  lastUsedAt?: string;
  backedUp?: boolean;
};

type StoreFile = { v: 1; passkeys: StoredPasskey[] };

const MAX_PASSKEYS = 10;
const CHALLENGE_TTL_MS = 3 * 60_000;
const TICKET_TTL_MS = 5 * 60_000;
const MAX_PENDING = 200;

export function defaultPasskeyStorePath(): string {
  return process.env.PASSKEY_STORE_PATH?.trim() || join(homedir(), ".ifood-mcp", "passkeys.json");
}

/* --------------------------------- store --------------------------------- */

export class PasskeyStore {
  private items: StoredPasskey[] = [];

  constructor(private readonly path: string) {
    if (!existsSync(path)) return;
    let parsed: StoreFile;
    try {
      parsed = JSON.parse(readFileSync(path, "utf8")) as StoreFile;
    } catch (e) {
      throw new Error(`Passkey file ${path} is unreadable (${(e as Error).message}). Fix or delete it to start over.`);
    }
    if (parsed?.v !== 1 || !Array.isArray(parsed.passkeys)) {
      throw new Error(`Passkey file ${path} has an unknown format. Fix or delete it to start over.`);
    }
    for (const p of parsed.passkeys) {
      if (typeof p?.id !== "string" || typeof p.publicKey !== "string" || typeof p.counter !== "number") {
        throw new Error(`Passkey file ${path} has an invalid entry. Fix or delete it to start over.`);
      }
    }
    this.items = parsed.passkeys;
  }

  list(): readonly StoredPasskey[] {
    return this.items;
  }

  get count(): number {
    return this.items.length;
  }

  find(id: string): StoredPasskey | undefined {
    return this.items.find((p) => p.id === id);
  }

  add(p: StoredPasskey): void {
    if (this.items.length >= MAX_PASSKEYS) throw new Error(`Limite de ${MAX_PASSKEYS} passkeys atingido.`);
    if (this.find(p.id)) throw new Error("Esta passkey já está cadastrada.");
    this.items = [...this.items, p];
    this.save();
  }

  update(id: string, patch: Partial<Pick<StoredPasskey, "counter" | "lastUsedAt" | "backedUp">>): void {
    this.items = this.items.map((p) => (p.id === id ? { ...p, ...patch } : p));
    this.save();
  }

  private save(): void {
    const dir = dirname(this.path);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const tmp = `${this.path}.tmp-${process.pid}-${randomBytes(6).toString("hex")}`;
    try {
      writeFileSync(tmp, JSON.stringify({ v: 1, passkeys: this.items } satisfies StoreFile, null, 2), {
        mode: 0o600,
        flag: "wx",
      });
      renameSync(tmp, this.path);
      chmodSync(this.path, 0o600);
    } finally {
      try {
        unlinkSync(tmp);
      } catch {
        // already renamed
      }
    }
  }
}

/* -------------------------------- service -------------------------------- */

export type PasskeyConfig = {
  /** Public URL the approval page is served at, e.g. https://pc.tailnet.ts.net */
  publicUrl: string;
  store: PasskeyStore;
  rpName?: string;
};

type Pending = { challenge: string; expiresAt: number };

export class PasskeyService {
  readonly rpID: string;
  readonly origin: string;
  private readonly store: PasskeyStore;
  private readonly rpName: string;
  private challenges = new Map<string, Pending>();
  private tickets = new Map<string, number>();

  constructor(cfg: PasskeyConfig) {
    const u = new URL(cfg.publicUrl);
    const loopback = u.hostname === "localhost";
    if (u.protocol !== "https:" && !(u.protocol === "http:" && loopback)) {
      throw new Error(`Passkeys need an https:// approval URL (got ${cfg.publicUrl}).`);
    }
    this.rpID = u.hostname;
    this.origin = u.origin;
    this.store = cfg.store;
    this.rpName = cfg.rpName ?? "iFood MCP";
  }

  /** True once at least one passkey exists: PIN approval and PIN enrollment stop working. */
  get required(): boolean {
    return this.store.count > 0;
  }

  list(): readonly StoredPasskey[] {
    return this.store.list();
  }

  /* ------------------------------ helpers ------------------------------ */

  private sweep(): void {
    const t = Date.now();
    for (const [k, v] of this.challenges) if (v.expiresAt < t) this.challenges.delete(k);
    for (const [k, exp] of this.tickets) if (exp < t) this.tickets.delete(k);
  }

  private remember(key: string, challenge: string): void {
    this.sweep();
    if (this.challenges.size >= MAX_PENDING) throw new Error("Muitas operações pendentes. Tente de novo em alguns minutos.");
    this.challenges.set(key, { challenge, expiresAt: Date.now() + CHALLENGE_TTL_MS });
  }

  /** Single use: the challenge is gone after this call, whatever the outcome. */
  private take(key: string): string | undefined {
    this.sweep();
    const p = this.challenges.get(key);
    this.challenges.delete(key);
    return p?.challenge;
  }

  private allowCredentials() {
    return this.store.list().map((p) => ({ id: p.id, transports: p.transports }));
  }

  private async authOptions(key: string): Promise<PublicKeyCredentialRequestOptionsJSON> {
    if (!this.required) throw new Error("Nenhuma passkey cadastrada.");
    const opts = await generateAuthenticationOptions({
      rpID: this.rpID,
      allowCredentials: this.allowCredentials(),
      userVerification: "required",
      timeout: 120_000,
    });
    this.remember(key, opts.challenge);
    return opts;
  }

  /** Verify an assertion against the challenge stored under key. Returns null or an error message. */
  private async verifyAuth(key: string, response: unknown): Promise<string | null> {
    const expectedChallenge = this.take(key);
    if (!expectedChallenge) return "O pedido de Face ID expirou. Tente de novo.";
    const r = response as AuthenticationResponseJSON;
    if (!r || typeof r !== "object" || typeof r.id !== "string") return "Resposta de passkey inválida.";
    const cred = this.store.find(r.id);
    if (!cred) return "Esta passkey não está cadastrada neste servidor.";
    try {
      const v = await verifyAuthenticationResponse({
        response: r,
        expectedChallenge,
        expectedOrigin: this.origin,
        expectedRPID: this.rpID,
        requireUserVerification: true,
        credential: {
          id: cred.id,
          publicKey: Buffer.from(cred.publicKey, "base64url"),
          counter: cred.counter,
          transports: cred.transports,
        },
      });
      if (!v.verified || !v.authenticationInfo.userVerified) return "Passkey não verificada.";
      this.store.update(cred.id, {
        counter: v.authenticationInfo.newCounter,
        lastUsedAt: new Date().toISOString(),
        backedUp: v.authenticationInfo.credentialBackedUp,
      });
      return null;
    } catch (e) {
      console.error(`[audit] passkey_verify_failed key=${key.split(":")[0]} err=${(e as Error).message.slice(0, 160)}`);
      return "Passkey não verificada.";
    }
  }

  /* ----------------------------- approvals ----------------------------- */

  approvalOptions(approvalId: string): Promise<PublicKeyCredentialRequestOptionsJSON> {
    return this.authOptions(`approve:${approvalId}`);
  }

  /** Null when the assertion is valid for exactly this approval. */
  verifyApproval(approvalId: string, response: unknown): Promise<string | null> {
    return this.verifyAuth(`approve:${approvalId}`, response);
  }

  /* ---------------------------- enrollment ---------------------------- */

  /** After the PIN was checked, and only while no passkey exists. */
  ticketFromPin(): string {
    if (this.required) throw new Error("Já existe passkey cadastrada: confirme com ela para adicionar outra.");
    return this.newTicket();
  }

  unlockOptions(): Promise<PublicKeyCredentialRequestOptionsJSON> {
    return this.authOptions("unlock");
  }

  /** Verify an existing passkey; returns a registration ticket or an error. */
  async ticketFromPasskey(response: unknown): Promise<{ ticket?: string; error?: string }> {
    const err = await this.verifyAuth("unlock", response);
    return err ? { error: err } : { ticket: this.newTicket() };
  }

  private newTicket(): string {
    this.sweep();
    if (this.tickets.size >= 20) throw new Error("Muitos cadastros pendentes. Tente de novo em alguns minutos.");
    const t = randomBytes(32).toString("base64url");
    this.tickets.set(t, Date.now() + TICKET_TTL_MS);
    return t;
  }

  private ticketValid(ticket: unknown): ticket is string {
    this.sweep();
    return typeof ticket === "string" && this.tickets.has(ticket);
  }

  async registrationOptions(ticket: unknown): Promise<PublicKeyCredentialCreationOptionsJSON> {
    if (!this.ticketValid(ticket)) throw new Error("Autorização de cadastro inválida ou expirada. Comece de novo.");
    const opts = await generateRegistrationOptions({
      rpName: this.rpName,
      rpID: this.rpID,
      userName: "aprovador",
      userDisplayName: "Aprovador de compras iFood MCP",
      userID: new TextEncoder().encode("ifood-mcp-owner"),
      attestationType: "none",
      excludeCredentials: this.allowCredentials(),
      authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
      timeout: 120_000,
    });
    this.remember(`register:${ticket}`, opts.challenge);
    return opts;
  }

  /** Registers the passkey and consumes the ticket. Returns null or an error message. */
  async register(ticket: unknown, response: unknown, label: string): Promise<string | null> {
    if (!this.ticketValid(ticket)) return "Autorização de cadastro inválida ou expirada. Comece de novo.";
    const expectedChallenge = this.take(`register:${ticket}`);
    this.tickets.delete(ticket);
    if (!expectedChallenge) return "O pedido de cadastro expirou. Comece de novo.";
    try {
      const v = await verifyRegistrationResponse({
        response: response as RegistrationResponseJSON,
        expectedChallenge,
        expectedOrigin: this.origin,
        expectedRPID: this.rpID,
        requireUserVerification: true,
      });
      if (!v.verified || !v.registrationInfo.userVerified) return "Cadastro não verificado.";
      const c = v.registrationInfo.credential;
      this.store.add({
        id: c.id,
        publicKey: Buffer.from(c.publicKey).toString("base64url"),
        counter: c.counter,
        transports: c.transports,
        label: label.slice(0, 60) || "passkey",
        createdAt: new Date().toISOString(),
        backedUp: v.registrationInfo.credentialBackedUp,
      });
      console.error(`[audit] passkey_registered label=${JSON.stringify(label.slice(0, 60))} total=${this.store.count}`);
      return null;
    } catch (e) {
      console.error(`[audit] passkey_register_failed err=${(e as Error).message.slice(0, 160)}`);
      return (e as Error).message.startsWith("Limite") || (e as Error).message.startsWith("Esta passkey")
        ? (e as Error).message
        : "Cadastro não verificado.";
    }
  }
}
