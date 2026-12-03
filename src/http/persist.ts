/**
 * Keeps the long-lived login state (registered MCP clients, MCP refresh tokens,
 * iFood sessions) in an encrypted file, so a server or PC restart doesn't
 * force a new login.
 *
 * File: IFOOD_STATE_FILE or ~/.ifood-mcp/http-state.enc — AES-256-GCM with a
 * key derived from IFOOD_TOKEN_ENCRYPTION_KEY, mode 0600, atomic writes.
 * Without the key nothing is written (tokens stay in memory only).
 * Short-lived state (pending logins, auth codes, checkout approvals) is never saved.
 */

import { homedir } from "os";
import { join } from "path";

import type { OAuthClientInformationFull } from "@modelcontextprotocol/sdk/shared/auth.js";

import { EncryptedJsonFile } from "../security/secure-file.js";
import type { InMemoryClientsStore, RefreshRecord, RefreshTokenStore, UserTokenStore, iFoodTokenPair } from "./store.js";

export type PersistedState = {
  v: 1;
  savedAt: number;
  clients: OAuthClientInformationFull[];
  refreshTokens: RefreshRecord[];
  userTokens: [string, iFoodTokenPair][];
};

export type PersistableStores = {
  clientsStore: InMemoryClientsStore;
  refreshTokens: RefreshTokenStore;
  userTokens: UserTokenStore;
};

export class StatePersistence {
  private timer?: NodeJS.Timeout;
  private chain: Promise<void> = Promise.resolve();

  constructor(
    private readonly file: EncryptedJsonFile<PersistedState>,
    private readonly stores: PersistableStores,
    private readonly debounceMs = 300
  ) {}

  /** Loads the saved state into the stores. Returns how many iFood sessions came back. */
  async load(): Promise<number> {
    const s = await this.file.read();
    if (!s || s.v !== 1) return 0;
    this.stores.clientsStore.restore(s.clients ?? []);
    this.stores.refreshTokens.restore(s.refreshTokens ?? []);
    this.stores.userTokens.restore(s.userTokens ?? []);
    return (s.userTokens ?? []).length;
  }

  /** Saves (debounced) whenever any of the stores changes. */
  attach(): void {
    const changed = () => this.schedule();
    this.stores.clientsStore.onChange = changed;
    this.stores.refreshTokens.onChange = changed;
    this.stores.userTokens.onChange = changed;
  }

  private schedule(): void {
    if (this.timer) clearTimeout(this.timer);
    this.timer = setTimeout(() => void this.flush(), this.debounceMs);
    this.timer.unref?.();
  }

  flush(): Promise<void> {
    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = undefined;
    }
    const state: PersistedState = {
      v: 1,
      savedAt: Math.floor(Date.now() / 1000),
      clients: this.stores.clientsStore.snapshot(),
      refreshTokens: this.stores.refreshTokens.snapshot(),
      userTokens: this.stores.userTokens.snapshot(),
    };
    this.chain = this.chain
      .then(() => this.file.write(state))
      .catch((e) => console.error(`[ifood-mcp] could not save login state: ${(e as Error).message}`));
    return this.chain;
  }
}

export function persistenceFromEnv(stores: PersistableStores): StatePersistence | undefined {
  const key = process.env.IFOOD_TOKEN_ENCRYPTION_KEY;
  if (!key) return undefined;
  const path = process.env.IFOOD_STATE_FILE || join(homedir(), ".ifood-mcp", "http-state.enc");
  return new StatePersistence(new EncryptedJsonFile<PersistedState>(path, key), stores);
}
