/**
 * SessionTokenProvider — a TokenProvider backed by the per-user UserTokenStore.
 * When a tool calls the iFood API and the access token is stale, we
 * transparently refresh using the stored refresh token and write the new pair
 * back to the store (kept encrypted on disk only if http/persist.ts is enabled).
 */

import type { TokenProvider } from "../index.js";
import { isExpired, refreshIfoodTokens } from "../ifood-refresh.js";
import type { UserTokenStore } from "./store.js";

/** One in-flight refresh per user, so concurrent calls don't burn the refresh token twice. */
const inflight = new Map<string, Promise<string | null>>();

export class SessionTokenProvider implements TokenProvider {
  constructor(
    private readonly userSub: string,
    private readonly store: UserTokenStore
  ) {}

  refreshAccessToken(): Promise<string | null> {
    let p = inflight.get(this.userSub);
    if (!p) {
      p = this.doRefresh().finally(() => inflight.delete(this.userSub));
      inflight.set(this.userSub, p);
    }
    return p;
  }

  private async doRefresh(): Promise<string | null> {
    const pair = this.store.get(this.userSub);
    if (!pair?.refreshToken) return null;
    const next = await refreshIfoodTokens(pair.refreshToken);
    if (!next) return null;
    // The user may have logged out while we were refreshing.
    if (!this.store.has(this.userSub)) return null;
    this.store.set(this.userSub, { ...pair, ...next });
    return next.accessToken;
  }

  async getValidToken(): Promise<{
    token: string | null;
    accountId: string;
    deviceId?: string;
    sessionId?: string;
    error?: string;
  }> {
    const pair = this.store.get(this.userSub);
    if (!pair) {
      return {
        token: null,
        accountId: "",
        error: "No iFood session found. Re-authenticate via the OAuth login page.",
      };
    }

    const ids = { deviceId: pair.deviceId, sessionId: pair.sessionId };

    if (!isExpired(pair.accessToken)) {
      return { token: pair.accessToken, accountId: pair.accountId, ...ids };
    }

    const newToken = await this.refreshAccessToken();
    if (newToken) {
      return { token: newToken, accountId: pair.accountId, ...ids };
    }

    return {
      token: null,
      accountId: pair.accountId,
      ...ids,
      error: "iFood token expired and refresh failed. Re-authenticate via the OAuth login page.",
    };
  }
}

/**
 * Background loop that proactively refreshes tokens before they expire.
 */
export function startTokenRefreshLoop(store: UserTokenStore, intervalMs = 60_000): () => void {
  const timer = setInterval(async () => {
    for (const userSub of store.allIds()) {
      const pair = store.get(userSub);
      if (!pair) continue;
      // Refresh if the access token expires within 120s
      if (!isExpired(pair.accessToken, 120)) continue;
      new SessionTokenProvider(userSub, store).refreshAccessToken().catch(() => {});
    }
  }, intervalMs);
  timer.unref?.();
  return () => clearInterval(timer);
}
