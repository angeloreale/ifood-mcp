/**
 * The approval pages on their own loopback-only listener.
 *
 * Only /checkout/* lives here: no MCP endpoint, no OAuth, no login. That is
 * what you expose to your phone (e.g. `tailscale serve` → https://pc.tailnet.ts.net),
 * while the MCP server itself stays on localhost.
 *
 * Environment:
 *   APPROVAL_PORT        listener port on 127.0.0.1 (default 3939)
 *   APPROVAL_PUBLIC_URL  URL the phone opens, e.g. https://pc.tailnet.ts.net
 *                        Approval links use it, and passkeys are bound to it.
 *   PASSKEY_STORE_PATH   default ~/.ifood-mcp/passkeys.json
 *   TELEGRAM_APPROVAL_*  approve from Telegram too (see telegram-approver.ts)
 */

import express from "express";
import type { Server } from "http";

import { securityHeaders } from "../http/security.js";
import { createApprovalRouter } from "./approval-router.js";
import { guardFromEnv, type CheckoutGuard } from "./guard.js";
import { defaultPasskeyStorePath, PasskeyService, PasskeyStore } from "./passkeys.js";
import { TelegramApprover, telegramConfigFromEnv } from "./telegram-approver.js";

const LOOPBACK = new Set(["127.0.0.1", "localhost", "[::1]"]);

export type ApprovalSetup = {
  guard: CheckoutGuard;
  passkeys?: PasskeyService;
  /** Telegram approval bot (not started yet: call telegram.start()). */
  telegram?: TelegramApprover;
  /** Base URL of approval links. */
  publicUrl: string;
  /** True when APPROVAL_PUBLIC_URL is set: serve the pages on their own listener. */
  separate: boolean;
  port: number;
};

/**
 * Build the guard and (when the approval URL allows it) passkey support.
 * @param fallbackUrl approval base URL when APPROVAL_PUBLIC_URL is not set
 */
export function approvalSetupFromEnv(fallbackUrl: string): ApprovalSetup {
  const port = Number(process.env.APPROVAL_PORT ?? 3939);
  const explicit = process.env.APPROVAL_PUBLIC_URL?.trim().replace(/\/$/, "");
  const publicUrl = explicit || fallbackUrl.replace(/\/$/, "");
  if (explicit) {
    const u = new URL(explicit);
    if (u.protocol !== "https:" && !LOOPBACK.has(u.hostname)) {
      throw new Error(`APPROVAL_PUBLIC_URL must be https:// (got ${explicit}). Use \`tailscale serve\` for a certificate.`);
    }
    if (u.pathname !== "/" || u.search || u.hash) throw new Error("APPROVAL_PUBLIC_URL must be an origin, without a path.");
  }

  const guard = guardFromEnv(publicUrl);

  let passkeys: PasskeyService | undefined;
  const u = new URL(publicUrl);
  if (guard.enabled && (u.protocol === "https:" || u.hostname === "localhost")) {
    passkeys = new PasskeyService({ publicUrl, store: new PasskeyStore(defaultPasskeyStorePath()) });
    guard.setPasskeyPolicy(() => passkeys!.required);
  }

  let telegram: TelegramApprover | undefined;
  const tg = telegramConfigFromEnv();
  if (tg && guard.enabled) {
    // Only link to the web page when a phone can open it (https, not loopback).
    const linkable = u.protocol === "https:" && !LOOPBACK.has(u.hostname);
    telegram = new TelegramApprover(guard, { ...tg, approvalUrl: linkable ? (id) => guard.approvalUrl(id) : undefined });
  } else if (tg) {
    console.error("[telegram] TELEGRAM_APPROVAL_BOT_TOKEN is set but checkout is disabled (no PIN): Telegram approvals are off.");
  }

  return { guard, passkeys, telegram, publicUrl, separate: !!explicit, port };
}

export function describeApproval(s: ApprovalSetup): string {
  if (!s.guard.enabled) return "DISABLED (set the approval PIN with `npm run pin:set`)";
  const how = s.passkeys?.required
    ? `web page: Face ID only (${s.passkeys.list().length} passkey(s))`
    : s.passkeys
      ? `PIN — register Face ID at ${s.publicUrl}/checkout/passkeys`
      : "PIN (passkeys need an https APPROVAL_PUBLIC_URL)";
  return `enabled, ${how}; links ${s.publicUrl}/checkout/approve/<id>${s.telegram ? `; ${s.telegram.describe()}` : ""}`;
}

/** Serve only the approval pages on 127.0.0.1:port. */
export function startApprovalServer(s: ApprovalSetup): Server {
  const allowedHosts = new Set(LOOPBACK);
  allowedHosts.add(new URL(s.publicUrl).hostname.toLowerCase());

  const app = express();
  app.disable("x-powered-by");
  app.use(securityHeaders({ https: s.publicUrl.startsWith("https:") }));
  // Reject anything not addressed to us (DNS-rebinding guard).
  app.use((req, res, next) => {
    const host = (req.headers.host ?? "").replace(/:\d+$/, "").toLowerCase();
    if (!allowedHosts.has(host)) {
      res.status(421).send("misdirected request");
      return;
    }
    next();
  });
  app.use(createApprovalRouter(s.guard, s.passkeys));
  app.use((_req, res) => {
    res.status(404).send("not found");
  });
  const server = app.listen(s.port, "127.0.0.1", () => {
    console.error(`[ifood-mcp] approval pages on 127.0.0.1:${s.port} → ${s.publicUrl}/checkout/approve/<id>`);
  });
  server.on("error", (e) => console.error(`[ifood-mcp] approval server failed: ${(e as Error).message}`));
  return server;
}
