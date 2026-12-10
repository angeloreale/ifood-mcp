/**
 * Login from the user's own Chrome (IFOOD_TRANSPORT=browser).
 *
 * The iFood website keeps its login in cookies on .ifood.com.br (aAccessToken,
 * aRefreshToken, aAccountId, aDeviceId, aSessionId) and renews them by itself
 * while its tab is open: each renewal also replaces the refresh token. A copy of
 * that refresh token pasted into the server goes stale as soon as the website
 * renews it, so the server must never renew on its own in this mode: it follows
 * the website instead, reading the current session from the iFood tab it
 * already drives.
 *
 * Safety:
 *  - tokens go from Chrome to this process over the local DevTools connection,
 *    and are never logged, shown or sent anywhere but iFood;
 *  - only cookies of https://www.ifood.com.br/ are read, from the server's own tab;
 *  - a session is only accepted for an account in ALLOWED_IFOOD_ACCOUNT_IDS (or, in
 *    stdio mode, the one account the server is configured for), and a sync only
 *    ever replaces the tokens of the SAME account;
 *  - nothing here is reachable from an MCP tool: the first login is a button on
 *    the local login page, later syncs only renew an existing session.
 */

import { isAccountAllowed } from "../http/security.js";

export type IfoodBrowserSession = {
  accessToken: string;
  refreshToken: string;
  accountId: string;
  deviceId: string;
  sessionId: string;
  /** access token expiry, unix seconds */
  exp: number;
};

export type CookieLike = { name: string; value: string };

/** Something that can read the iFood cookies from the user's Chrome (the browser transport). */
export interface IfoodCookieSource {
  /** `reload` first reloads the iFood tab so the website renews an expired login. */
  readIfoodCookies(opts: { reload: boolean }): Promise<CookieLike[]>;
}

const JWT_RE = /^[\w-]+\.([\w-]+)\.[\w-]+$/;
const ID_RE = /^[\w-]{8,64}$/;

function jwtPayload(token: string): { sub?: unknown; exp?: unknown } | null {
  const m = JWT_RE.exec(token);
  if (!m) return null;
  try {
    return JSON.parse(Buffer.from(m[1], "base64url").toString());
  } catch {
    return null;
  }
}

/** Builds the session from the website's cookies, or null when there is no usable login. */
export function sessionFromCookies(cookies: CookieLike[]): IfoodBrowserSession | null {
  const get = (name: string) => cookies.find((c) => c.name === name)?.value?.trim() ?? "";
  const accessToken = get("aAccessToken").replace(/^Bearer\s+/i, "");
  const payload = accessToken ? jwtPayload(accessToken) : null;
  if (!payload || typeof payload.sub !== "string" || !ID_RE.test(payload.sub)) return null;
  const sub = payload.sub;
  const exp = typeof payload.exp === "number" ? payload.exp : 0;
  if (!exp) return null;
  // The website's own account cookie must agree with the token.
  const cookieAccount = get("aAccountId");
  if (cookieAccount && cookieAccount.toLowerCase() !== sub.toLowerCase()) return null;
  const deviceId = get("aDeviceId");
  const sessionId = get("aSessionId");
  return {
    accessToken,
    refreshToken: get("aRefreshToken"),
    accountId: sub,
    deviceId: ID_RE.test(deviceId) ? deviceId : "",
    sessionId: ID_RE.test(sessionId) ? sessionId : "",
    exp,
  };
}

export type BrowserSessionResult =
  | { ok: true; session: IfoodBrowserSession }
  | { ok: false; reason: "chrome" | "logged-out" | "expired" | "not-allowed" | "other-account"; accountId?: string; detail?: string };

/**
 * Reads the current login from Chrome. When the website's token is expired (or
 * about to be), reloads the iFood tab once so the website renews it, and reads again.
 *
 * `expectAccount`: only accept this account (background sync of an existing session).
 * `isAllowed`: which accounts this server serves at all. Defaults to
 * ALLOWED_IFOOD_ACCOUNT_IDS (empty = nobody); the caller may only narrow or
 * replace it with an explicit policy of its own, never skip it.
 */
export async function readBrowserSession(
  source: IfoodCookieSource,
  opts: {
    expectAccount?: string;
    isAllowed?: (accountId: string) => boolean;
    minValiditySec?: number;
    now?: () => number;
  } = {}
): Promise<BrowserSessionResult> {
  const isAllowed = opts.isAllowed ?? ((id: string) => isAccountAllowed(id));
  const minValidity = opts.minValiditySec ?? 120;
  const now = opts.now ?? (() => Date.now() / 1000);
  let session: IfoodBrowserSession | null = null;
  for (const reload of [false, true]) {
    let cookies: CookieLike[];
    try {
      cookies = await source.readIfoodCookies({ reload });
    } catch (e) {
      return { ok: false, reason: "chrome", detail: (e as Error).message.slice(0, 300) };
    }
    session = sessionFromCookies(cookies);
    if (session && session.exp - now() > minValidity) break;
  }
  if (!session) return { ok: false, reason: "logged-out" };
  if (opts.expectAccount && session.accountId.toLowerCase() !== opts.expectAccount.toLowerCase()) {
    return { ok: false, reason: "other-account", accountId: session.accountId };
  }
  if (!isAllowed(session.accountId)) return { ok: false, reason: "not-allowed", accountId: session.accountId };
  if (session.exp - now() <= minValidity) return { ok: false, reason: "expired", accountId: session.accountId };
  return { ok: true, session };
}

/** Message for the person (bot reply or login page). Never contains tokens. */
export function browserSessionMessage(r: Extract<BrowserSessionResult, { ok: false }>): string {
  switch (r.reason) {
    case "chrome":
      return `Não consegui falar com o seu Chrome. Deixe o Chrome aberto e, se ele perguntar "Permitir depuração remota?", clique em Permitir. (${r.detail ?? ""})`;
    case "logged-out":
      return "O iFood não está logado no seu Chrome. Abra www.ifood.com.br no Chrome, entre na sua conta e tente de novo.";
    case "expired":
      return "O login do iFood no seu Chrome expirou e o site não renovou sozinho. Abra www.ifood.com.br no Chrome, entre de novo e tente outra vez.";
    case "not-allowed":
      return `O Chrome está logado numa conta do iFood que não está liberada neste servidor (${r.accountId}).`;
    case "other-account":
      return `O Chrome está logado em outra conta do iFood (${r.accountId}). Entre no Chrome com a conta conectada a este servidor.`;
  }
}
