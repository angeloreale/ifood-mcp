/**
 * SessionTokenProvider — a TokenProvider backed by the per-user UserTokenStore.
 * When a tool calls the iFood API and the access token is stale, we renew it
 * transparently and write the new pair back to the store (kept encrypted on
 * disk only if http/persist.ts is enabled).
 *
 * How it renews depends on the transport:
 *  - direct: exchanges the stored refresh token with iFood;
 *  - browser (the user's Chrome): reads the current login from the iFood website
 *    in Chrome, which renews itself, only when a tool call needs it (never in the
 *    background, so Chrome is left alone while the bot isn't used). The server never spends the refresh token
 *    there, because that would log the website out (see browser-session.ts).
 */

import type { TokenProvider } from "../index.js";
import { isExpired, refreshIfoodTokens } from "../ifood-refresh.js";
import { IFOOD_TRANSPORT } from "../security/net.js";
import { browserTransportFromEnv } from "../security/browser-transport.js";
import { browserSessionMessage, readBrowserSession, type IfoodCookieSource } from "../security/browser-session.js";
import type { UserTokenStore } from "./store.js";

/** One in-flight refresh per user, so concurrent calls don't burn the refresh token twice. */
const inflight = new Map<string, Promise<string | null>>();
/** Why the last renewal failed, per user: shown to the person instead of a generic "expired". */
const lastFailure = new Map<string, string>();
/** Last failure logged per user, so a dead session doesn't log every minute. */
const lastLogged = new Map<string, { msg: string; at: number }>();
const RELOG_MS = 30 * 60_000;
/** After a failed renewal the background loop waits this long (a tool call still retries at once). */
const LOOP_BACKOFF_MS = 5 * 60_000;
const failedAt = new Map<string, number>();
/**
 * Browser mode: how often a tool call re-reads the login in Chrome even while the
 * saved token is still valid. Calls must carry the same login (token, device and
 * session ids) as the page they are sent from; after a re-login in Chrome, or a
 * switch to another Chrome profile, the old token makes iFood answer with empty
 * results and rate limits.
 */
const BROWSER_SYNC_MS = 60_000;
const lastSync = new Map<string, number>();

let cookieSource: () => IfoodCookieSource | undefined = () =>
  IFOOD_TRANSPORT === "browser" ? browserTransportFromEnv() : undefined;

/** Tests only: where browser-mode sessions are read from (undefined = direct mode). */
export function setCookieSourceForTests(src: (() => IfoodCookieSource | undefined) | undefined): void {
  lastSync.clear();
  cookieSource = src ?? (() => (IFOOD_TRANSPORT === "browser" ? browserTransportFromEnv() : undefined));
}

function noteFailure(userSub: string, msg: string): void {
  lastFailure.set(userSub, msg);
  failedAt.set(userSub, Date.now());
  const prev = lastLogged.get(userSub);
  if (prev?.msg === msg && Date.now() - prev.at < RELOG_MS) return;
  lastLogged.set(userSub, { msg, at: Date.now() });
  console.error(`[ifood-mcp] session renewal failed for account ${userSub.slice(0, 8)}: ${msg}`);
}

function noteSuccess(userSub: string, how: string): void {
  lastFailure.delete(userSub);
  failedAt.delete(userSub);
  if (lastLogged.delete(userSub)) console.error(`[ifood-mcp] session renewed for account ${userSub.slice(0, 8)} (${how})`);
}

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
    if (!pair) return null;

    const source = cookieSource();
    if (source) {
      const r = await readBrowserSession(source, { expectAccount: pair.accountId || this.userSub });
      if (!r.ok) {
        noteFailure(this.userSub, browserSessionMessage(r));
        return null;
      }
      // The user may have logged out while we were reading.
      if (!this.store.has(this.userSub)) return null;
      const s = r.session;
      if (s.accessToken === pair.accessToken && s.deviceId === pair.deviceId && s.sessionId === pair.sessionId) {
        noteSuccess(this.userSub, "from Chrome");
        return s.accessToken; // already in step with Chrome
      }
      if (s.deviceId !== pair.deviceId && pair.deviceId) {
        console.error(`[ifood-mcp] account ${this.userSub.slice(0, 8)}: Chrome is logged in as another device now; following it`);
      }
      this.store.set(this.userSub, {
        accessToken: s.accessToken,
        refreshToken: s.refreshToken || pair.refreshToken,
        accountId: pair.accountId,
        deviceId: s.deviceId || pair.deviceId,
        sessionId: s.sessionId || pair.sessionId,
      });
      noteSuccess(this.userSub, "from Chrome");
      return s.accessToken;
    }

    if (!pair.refreshToken) {
      noteFailure(this.userSub, "no refresh token saved: log in again.");
      return null;
    }
    const next = await refreshIfoodTokens(pair.refreshToken);
    if (!next) {
      noteFailure(this.userSub, "iFood refused the refresh token: log in again.");
      return null;
    }
    // The user may have logged out while we were refreshing.
    if (!this.store.has(this.userSub)) return null;
    this.store.set(this.userSub, { ...pair, ...next });
    noteSuccess(this.userSub, "refresh token");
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

    // Browser mode: keep in step with the login in Chrome (at most once a minute).
    if (cookieSource() && Date.now() - (lastSync.get(this.userSub) ?? 0) >= BROWSER_SYNC_MS) {
      lastSync.set(this.userSub, Date.now());
      const synced = await this.refreshAccessToken();
      const now = this.store.get(this.userSub);
      if (synced && now) return { token: synced, accountId: now.accountId, deviceId: now.deviceId, sessionId: now.sessionId };
      // Couldn't read Chrome: a still-valid saved token is used below; the reason is kept.
    }

    if (!isExpired(pair.accessToken)) {
      return { token: pair.accessToken, accountId: pair.accountId, deviceId: pair.deviceId, sessionId: pair.sessionId };
    }

    const newToken = await this.refreshAccessToken();
    const now = this.store.get(this.userSub) ?? pair;
    if (newToken) {
      return { token: newToken, accountId: now.accountId, deviceId: now.deviceId, sessionId: now.sessionId };
    }

    return {
      token: null,
      accountId: pair.accountId,
      deviceId: pair.deviceId,
      sessionId: pair.sessionId,
      error: `O login do iFood expirou e não consegui renová-lo. ${lastFailure.get(this.userSub) ?? "Faça login de novo."}`,
    };
  }
}

/**
 * Background loop that proactively refreshes tokens before they expire.
 */
export function startTokenRefreshLoop(store: UserTokenStore, intervalMs = 60_000): () => void {
  const timer = setInterval(async () => {
    // Browser mode: no background renewal. Renewing reads (and may reload) the iFood
    // tab, which makes iFood's bot check pop up captchas while nobody is using the bot.
    // The login is read from Chrome on the next tool call instead (getValidToken).
    if (cookieSource()) return;
    for (const userSub of store.allIds()) {
      const pair = store.get(userSub);
      if (!pair) continue;
      // Refresh if the access token expires within 120s
      if (!isExpired(pair.accessToken, 120)) continue;
      // Don't knock on a closed Chrome (or re-ask "Allow?") every minute.
      if (Date.now() - (failedAt.get(userSub) ?? 0) < LOOP_BACKOFF_MS) continue;
      new SessionTokenProvider(userSub, store).refreshAccessToken().catch(() => {});
    }
  }, intervalMs);
  timer.unref?.();
  return () => clearInterval(timer);
}
