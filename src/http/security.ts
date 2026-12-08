/**
 * HTTP-mode hardening: security headers, rate limits, account allowlist,
 * OAuth redirect-URI policy and startup config checks.
 */

import "dotenv/config"; // env must be loaded before the module-level config below
import type { Request, RequestHandler, Response } from "express";
import { ipKeyGenerator, rateLimit, type Options } from "express-rate-limit";

import { SCRIPT_CSP_HASH, page } from "./ui.js";

/* ------------------------------ env parsing ------------------------------ */

function csv(v: string | undefined): string[] {
  return (v ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

/** iFood account IDs allowed to log in. Empty = nobody (fail closed). */
export const ALLOWED_ACCOUNT_IDS = new Set(csv(process.env.ALLOWED_IFOOD_ACCOUNT_IDS).map((s) => s.toLowerCase()));

export function isAccountAllowed(...ids: (string | undefined)[]): boolean {
  return ids.some((id) => !!id && ALLOWED_ACCOUNT_IDS.has(id.toLowerCase()));
}

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);

export function isLoopbackHost(hostname: string): boolean {
  return LOOPBACK_HOSTS.has(hostname.toLowerCase());
}

/** Non-loopback redirect hosts accepted at dynamic client registration (https only). */
const ALLOWED_REDIRECT_HOSTS = new Set(
  csv(process.env.ALLOWED_REDIRECT_HOSTS ?? "claude.ai,claude.com").map((s) => s.toLowerCase())
);
/** Custom URI schemes accepted (e.g. "cursor"). Off by default. */
const ALLOWED_REDIRECT_SCHEMES = new Set(csv(process.env.ALLOWED_REDIRECT_SCHEMES).map((s) => s.toLowerCase().replace(/:$/, "")));

export function isRedirectUriAllowed(raw: string): boolean {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return false;
  }
  if (u.username || u.password || u.hash) return false;
  const scheme = u.protocol.replace(/:$/, "");
  if (scheme === "http" || scheme === "https") {
    if (isLoopbackHost(u.hostname)) return true;
    return scheme === "https" && ALLOWED_REDIRECT_HOSTS.has(u.hostname.toLowerCase());
  }
  return ALLOWED_REDIRECT_SCHEMES.has(scheme);
}

export function describeRedirectPolicy(): string {
  return `loopback (localhost/127.0.0.1), https://{${[...ALLOWED_REDIRECT_HOSTS].join(",")}}${
    ALLOWED_REDIRECT_SCHEMES.size ? `, schemes {${[...ALLOWED_REDIRECT_SCHEMES].join(",")}}` : ""
  }`;
}

/** Validate PUBLIC_URL: https required unless it is loopback or explicitly overridden. */
export function checkPublicUrl(publicUrl: string): void {
  const u = new URL(publicUrl);
  if (u.protocol === "https:") return;
  if (u.protocol === "http:" && isLoopbackHost(u.hostname)) return;
  if (process.env.ALLOW_INSECURE_HTTP === "1") {
    console.warn(`[security] WARNING: PUBLIC_URL ${publicUrl} is plain http — tokens and PINs travel unencrypted.`);
    return;
  }
  console.error(
    `PUBLIC_URL must be https:// when not on localhost (got ${publicUrl}). Put the server behind TLS, or set ALLOW_INSECURE_HTTP=1 if you really know what you're doing.`
  );
  process.exit(1);
}

export function trustProxySetting(): boolean | number | string | undefined {
  const v = process.env.TRUST_PROXY?.trim();
  if (!v) return undefined;
  if (/^\d+$/.test(v)) return Number(v);
  if (v === "true") return true;
  if (v === "false") return false;
  return v; // e.g. "loopback", "uniquelocal", an IP/CIDR list
}

/* ---------------------------- security headers --------------------------- */

export function securityHeaders(opts: { https: boolean }): RequestHandler {
  const csp = [
    "default-src 'none'",
    `script-src ${SCRIPT_CSP_HASH}`,
    "connect-src 'self'",
    "style-src 'unsafe-inline'",
    "img-src 'self' data:",
    "base-uri 'none'",
    "frame-ancestors 'none'",
  ].join("; ");
  return (_req, res, next) => {
    res.setHeader("Content-Security-Policy", csp);
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
    res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
    res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()");
    if (opts.https) res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
    next();
  };
}

/** For HTML pages that carry flow state: never cache. */
export const noStore: RequestHandler = (_req, res, next) => {
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Pragma", "no-cache");
  next();
};

/**
 * Refuse state-changing requests that a browser marks as coming from another
 * site (Fetch Metadata). Browsers without the header are let through: the
 * pages also need a PIN or a passkey bound to this origin.
 */
export const sameOriginOnly: RequestHandler = (req, res, next) => {
  if (req.method === "GET" || req.method === "HEAD") return next();
  const site = req.header("sec-fetch-site");
  if (site && site !== "same-origin" && site !== "none") {
    console.error(`[security] blocked cross-site ${req.method} ${req.path} (sec-fetch-site=${site})`);
    res.status(403).send("cross-site request refused");
    return;
  }
  next();
};

/* ------------------------------ rate limits ------------------------------ */

function htmlTooMany(_req: Request, res: Response) {
  res
    .status(429)
    .send(
      page(
        `<h1>Muitas tentativas</h1><p class="sub">Você fez muitas requisições em pouco tempo. Aguarde alguns minutos e tente de novo.</p>`
      )
    );
}

function limiter(opts: Partial<Options>): RequestHandler {
  return rateLimit({ standardHeaders: "draft-7", legacyHeaders: false, ...opts });
}

const MIN = 60 * 1000;

export const rateLimits = {
  /** Login/approval page views. */
  pages: limiter({ windowMs: MIN, limit: 60, handler: htmlTooMany }),
  /** Sending an OTP: per IP. */
  otpSendPerIp: limiter({ windowMs: 15 * MIN, limit: 5, handler: htmlTooMany }),
  /** Sending an OTP: whole server (stops SMS/WhatsApp bombing through us). */
  otpSendGlobal: limiter({ windowMs: 60 * MIN, limit: 30, keyGenerator: () => "global", handler: htmlTooMany }),
  /** Typing an OTP / email / pasted token. */
  loginVerify: limiter({ windowMs: 15 * MIN, limit: 15, handler: htmlTooMany }),
  /** Typing the checkout approval PIN. */
  approvalPost: limiter({ windowMs: 15 * MIN, limit: 10, handler: htmlTooMany }),
  /** Passkey ceremonies (JSON): options + verify per attempt. */
  passkey: limiter({
    windowMs: 15 * MIN,
    limit: 40,
    handler: (_req, res) => {
      res.status(429).json({ error: "Muitas tentativas. Aguarde alguns minutos." });
    },
  }),
  /** MCP calls, per authenticated user (falls back to IP). */
  mcp: limiter({
    windowMs: MIN,
    limit: Number(process.env.MCP_RATE_LIMIT_PER_MIN ?? 120),
    keyGenerator: (req) => {
      const sub = (req as Request & { auth?: { extra?: { userSub?: unknown } } }).auth?.extra?.userSub;
      return typeof sub === "string" && sub ? `u:${sub}` : ipKeyGenerator(req.ip ?? "");
    },
    message: { jsonrpc: "2.0", error: { code: -32000, message: "Rate limit exceeded" }, id: null },
  }),
};
