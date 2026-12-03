/**
 * Tiny loopback-only HTTP server that hosts the checkout approval page when
 * the MCP runs over stdio (there is no other HTTP server in that mode).
 */

import express from "express";
import type { Server } from "http";

import { securityHeaders } from "../http/security.js";
import { createApprovalRouter } from "./approval-router.js";
import type { CheckoutGuard } from "./guard.js";

export function startLocalApprovalServer(guard: CheckoutGuard, port: number): Server {
  const app = express();
  app.disable("x-powered-by");
  app.use(securityHeaders({ https: false }));
  // Reject anything not addressed to loopback (DNS-rebinding guard).
  app.use((req, res, next) => {
    const host = (req.headers.host ?? "").replace(/:\d+$/, "");
    if (host !== "127.0.0.1" && host !== "localhost") {
      res.status(421).send("misdirected request");
      return;
    }
    next();
  });
  app.use(createApprovalRouter(guard));
  const server = app.listen(port, "127.0.0.1", () => {
    console.error(`[ifood-mcp] checkout approval page on http://127.0.0.1:${port}/checkout/approve/<id>`);
  });
  server.on("error", (e) => console.error(`[ifood-mcp] approval server failed: ${(e as Error).message}`));
  server.unref(); // the stdio transport owns the process lifetime
  return server;
}
