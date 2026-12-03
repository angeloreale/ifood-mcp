/**
 * Shared helpers for iFood JWTs: expiry checks and the refresh-token call.
 */

import { REFRESH_URL, ifoodHttp } from "./security/net.js";

export function jwtExp(token: string): number {
  try {
    const p = token.split(".")[1];
    const decoded = JSON.parse(Buffer.from(p, "base64url").toString());
    return typeof decoded.exp === "number" ? decoded.exp : 0;
  } catch {
    return 0;
  }
}

export function isExpired(token: string | undefined, marginSec = 30): boolean {
  if (!token) return true;
  return Date.now() / 1000 >= jwtExp(token) - marginSec;
}

/** Exchange an iFood refresh token for a new pair. Returns null on any failure. */
export async function refreshIfoodTokens(
  refreshToken: string
): Promise<{ accessToken: string; refreshToken: string } | null> {
  if (!refreshToken) return null;
  // Refresh tokens may be opaque; only skip when it's a JWT we know has expired.
  const exp = jwtExp(refreshToken);
  if (exp && exp <= Date.now() / 1000) return null;
  try {
    const res = await ifoodHttp.post(
      REFRESH_URL,
      { refreshToken, grantType: "refresh_token" },
      { headers: { "content-type": "application/json" } }
    );
    const newAccess = res.data?.accessToken || res.data?.access_token;
    const newRefresh = res.data?.refreshToken || res.data?.refresh_token;
    if (typeof newAccess !== "string" || !newAccess) return null;
    return { accessToken: newAccess, refreshToken: typeof newRefresh === "string" && newRefresh ? newRefresh : refreshToken };
  } catch {
    return null;
  }
}
