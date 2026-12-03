/**
 * In-memory stores for the OAuth 2.1 authorization server and downstream
 * iFood API session tokens. Single-process only.
 *
 * The long-lived ones (clients, MCP refresh tokens, iFood sessions) can be
 * snapshotted and restored, and call `onChange` when they change, so
 * http/persist.ts can keep an encrypted copy on disk across restarts.
 */

import { randomBytes, randomUUID } from "crypto";
import type { OAuthClientInformationFull } from "@modelcontextprotocol/sdk/shared/auth.js";
import type { OAuthRegisteredClientsStore } from "@modelcontextprotocol/sdk/server/auth/clients.js";
import { InvalidClientMetadataError } from "@modelcontextprotocol/sdk/server/auth/errors.js";

import { describeRedirectPolicy, isRedirectUriAllowed } from "./security.js";

const nowSec = () => Math.floor(Date.now() / 1000);

function randomId(bytes = 16): string {
  return randomBytes(bytes).toString("hex");
}

/* ----------------------------- DCR clients -------------------------------- */

const MAX_CLIENTS = 500;

export class InMemoryClientsStore implements OAuthRegisteredClientsStore {
  private clients = new Map<string, OAuthClientInformationFull>();
  onChange?: () => void;

  snapshot(): OAuthClientInformationFull[] {
    return Array.from(this.clients.values());
  }

  restore(list: OAuthClientInformationFull[]): void {
    for (const c of list.slice(-MAX_CLIENTS)) if (c?.client_id) this.clients.set(c.client_id, c);
  }

  getClient(clientId: string): OAuthClientInformationFull | undefined {
    return this.clients.get(clientId);
  }

  async registerClient(
    client: Omit<OAuthClientInformationFull, "client_id" | "client_id_issued_at">
  ): Promise<OAuthClientInformationFull> {
    // Only let clients register callbacks we trust; otherwise anyone could
    // register "evil.com/callback" and phish an authorization out of you.
    const bad = (client.redirect_uris ?? []).filter((u) => !isRedirectUriAllowed(String(u)));
    if (!client.redirect_uris?.length || bad.length) {
      console.warn(`[security] client registration refused: redirect_uris ${bad.join(", ") || "(none)"}`);
      throw new InvalidClientMetadataError(
        `redirect_uri not allowed. Allowed: ${describeRedirectPolicy()}. Configure ALLOWED_REDIRECT_HOSTS / ALLOWED_REDIRECT_SCHEMES.`
      );
    }
    if (this.clients.size >= MAX_CLIENTS) {
      // drop the oldest registration
      const oldest = this.clients.keys().next().value;
      if (oldest) this.clients.delete(oldest);
    }
    const full: OAuthClientInformationFull = {
      ...client,
      client_id: `ifood_${randomId(12)}`,
      client_id_issued_at: Math.floor(Date.now() / 1000),
    };
    this.clients.set(full.client_id, full);
    this.onChange?.();
    return full;
  }
}

/* ----------------------- Pending authorization flows ---------------------- */

export type PendingAuthFlow = {
  flowId: string;
  clientId: string;
  redirectUri: string;
  state?: string;
  scopes: string[];
  codeChallenge: string;
  resource?: string;
  createdAt: number;
  expiresAt: number;
  /** Per-flow device + session UUIDs. Generated at flow creation; bound to the eventual iFood tokens. */
  deviceId: string;
  sessionId: string;
  /** Step 2 → 3 link: opaque key returned by /authorization-codes. */
  otpKey?: string;
  /** Identifier the user submitted (email or "+55..."). For UX echo-back. */
  identifier?: string;
  /** "EMAIL" | "SMS" | "WHATSAPP" — channel chosen for OTP delivery. */
  otpChannel?: string;
  /** Resolved email — as typed (email login) or supplied via the email-challenge page (phone login). */
  resolvedEmail?: string;
  /** Opaque token from step 3, reused in steps 4 and 5. */
  otpToken?: string;
  /** Masked email returned by step 4 — shown as a hint when prompting for the real email. */
  maskedEmail?: string;
  /** One-shot error message for the next page render (kept server-side, never in URLs). */
  flash?: string;
  /** How many OTPs this flow has sent. */
  otpSends?: number;
  /** How many code/email/token submissions this flow has had. */
  verifyAttempts?: number;
};

const MAX_PENDING_FLOWS = 200;

export class PendingAuthStore {
  private flows = new Map<string, PendingAuthFlow>();

  isFull(): boolean {
    this.sweep();
    return this.flows.size >= MAX_PENDING_FLOWS;
  }

  sweep(): void {
    const t = nowSec();
    for (const [id, f] of this.flows) if (f.expiresAt < t) this.flows.delete(id);
  }

  create(
    partial: Omit<PendingAuthFlow, "flowId" | "createdAt" | "expiresAt" | "deviceId" | "sessionId"> &
      Partial<Pick<PendingAuthFlow, "deviceId" | "sessionId">>,
    ttlSec = 600
  ): PendingAuthFlow {
    const now = Math.floor(Date.now() / 1000);
    const flow: PendingAuthFlow = {
      ...partial,
      flowId: randomId(16),
      createdAt: now,
      expiresAt: now + ttlSec,
      deviceId: partial.deviceId ?? randomUUID(),
      sessionId: partial.sessionId ?? randomUUID(),
    };
    this.flows.set(flow.flowId, flow);
    return flow;
  }

  get(flowId: string): PendingAuthFlow | undefined {
    const f = this.flows.get(flowId);
    if (!f) return undefined;
    if (f.expiresAt < Math.floor(Date.now() / 1000)) {
      this.flows.delete(flowId);
      return undefined;
    }
    return f;
  }

  update(flowId: string, patch: Partial<PendingAuthFlow>): void {
    const f = this.flows.get(flowId);
    if (!f) return;
    this.flows.set(flowId, { ...f, ...patch });
  }

  delete(flowId: string): void {
    this.flows.delete(flowId);
  }
}

/* ---------------------- Authorization codes (short-lived) ----------------- */

export type AuthCode = {
  code: string;
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  scopes: string[];
  resource?: string;
  userSub: string;
  expiresAt: number;
};

export class AuthCodeStore {
  private codes = new Map<string, AuthCode>();

  sweep(): void {
    const t = nowSec();
    for (const [c, ac] of this.codes) if (ac.expiresAt < t) this.codes.delete(c);
  }

  create(partial: Omit<AuthCode, "code" | "expiresAt">, ttlSec = 60): AuthCode {
    const ac: AuthCode = {
      ...partial,
      code: randomId(24),
      expiresAt: Math.floor(Date.now() / 1000) + ttlSec,
    };
    this.codes.set(ac.code, ac);
    return ac;
  }

  peek(code: string): AuthCode | undefined {
    const ac = this.codes.get(code);
    if (!ac) return undefined;
    if (ac.expiresAt < Math.floor(Date.now() / 1000)) {
      this.codes.delete(code);
      return undefined;
    }
    return ac;
  }

  take(code: string): AuthCode | undefined {
    const ac = this.peek(code);
    if (!ac) return undefined;
    this.codes.delete(code);
    return ac;
  }
}

/* ------------------------- MCP refresh tokens ----------------------------- */

export type RefreshRecord = {
  refreshToken: string;
  clientId: string;
  userSub: string;
  resource?: string;
  scopes: string[];
  expiresAt: number;
};

export class RefreshTokenStore {
  private tokens = new Map<string, RefreshRecord>();
  onChange?: () => void;

  snapshot(): RefreshRecord[] {
    return Array.from(this.tokens.values());
  }

  restore(list: RefreshRecord[]): void {
    const t = nowSec();
    for (const r of list) if (r?.refreshToken && r.expiresAt >= t) this.tokens.set(r.refreshToken, r);
  }

  create(
    partial: Omit<RefreshRecord, "refreshToken" | "expiresAt">,
    ttlSec = 60 * 60 * 24 * 30
  ): RefreshRecord {
    const r: RefreshRecord = {
      ...partial,
      refreshToken: randomId(32),
      expiresAt: Math.floor(Date.now() / 1000) + ttlSec,
    };
    this.tokens.set(r.refreshToken, r);
    this.onChange?.();
    return r;
  }

  take(token: string): RefreshRecord | undefined {
    const r = this.tokens.get(token);
    if (!r) return undefined;
    this.tokens.delete(token); // single-use rotation
    this.onChange?.();
    if (r.expiresAt < Math.floor(Date.now() / 1000)) return undefined;
    return r;
  }

  countForUser(userSub: string): number {
    let n = 0;
    for (const r of this.tokens.values()) if (r.userSub === userSub && r.expiresAt >= nowSec()) n++;
    return n;
  }

  revokeAllForUser(userSub: string): void {
    for (const [t, r] of this.tokens) if (r.userSub === userSub) this.tokens.delete(t);
    this.onChange?.();
  }

  sweep(): void {
    const t = nowSec();
    const before = this.tokens.size;
    for (const [k, r] of this.tokens) if (r.expiresAt < t) this.tokens.delete(k);
    if (this.tokens.size !== before) this.onChange?.();
  }
}

/* ------------------- Per-user iFood API tokens (downstream) --------------- */

export type iFoodTokenPair = {
  accessToken: string;
  refreshToken: string;
  accountId: string;
  deviceId: string;
  sessionId: string;
};

export class UserTokenStore {
  private byId = new Map<string, iFoodTokenPair>();
  onChange?: () => void;

  snapshot(): [string, iFoodTokenPair][] {
    return Array.from(this.byId.entries());
  }

  restore(list: [string, iFoodTokenPair][]): void {
    for (const [sub, pair] of list) if (sub && pair?.accessToken) this.byId.set(sub, pair);
  }

  set(userSub: string, pair: iFoodTokenPair): void {
    this.byId.set(userSub, pair);
    this.onChange?.();
  }

  get(userSub: string): iFoodTokenPair | undefined {
    return this.byId.get(userSub);
  }

  has(userSub: string): boolean {
    return this.byId.has(userSub);
  }

  delete(userSub: string): void {
    if (this.byId.delete(userSub)) this.onChange?.();
  }

  allIds(): string[] {
    return Array.from(this.byId.keys());
  }
}
