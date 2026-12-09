#!/usr/bin/env node
/**
 * Remote MCP server for iFood.
 *
 * Exposes the iFood tools over the Streamable HTTP transport with
 * OAuth 2.1 authorization as specified by the MCP Authorization spec.
 *
 * Endpoints:
 *   GET  /.well-known/oauth-authorization-server
 *   GET  /.well-known/oauth-protected-resource
 *   POST /register   (RFC 7591 DCR — redirect URIs restricted)
 *   GET  /authorize
 *   POST /token
 *   POST /revoke
 *   GET  /login      (HTML — iFood OTP login, allowlisted accounts only)
 *   GET  /checkout/approve/:id  (HTML — human approval of a purchase; on its own
 *                                 listener at APPROVAL_PORT when APPROVAL_PUBLIC_URL is set)
 *   GET  /checkout/passkeys     (HTML — register Face ID for approvals)
 *   ALL  /mcp        (MCP Streamable HTTP, Bearer-protected)
 *   GET  /healthz
 *
 * Environment: see .env.example.
 */

import "dotenv/config";

import express from "express";

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  type CallToolRequest,
  type CallToolResult,
  type Tool,
} from "@modelcontextprotocol/sdk/types.js";
import { mcpAuthRouter } from "@modelcontextprotocol/sdk/server/auth/router.js";
import { requireBearerAuth } from "@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js";

import { toolDefinitions, executeTool } from "./index.js";
import { iFoodOAuthProvider } from "./http/provider.js";
import { createLoginRouter } from "./http/login-router.js";
import { SessionTokenProvider, startTokenRefreshLoop } from "./http/session-provider.js";
import {
  ALLOWED_ACCOUNT_IDS,
  checkPublicUrl,
  describeRedirectPolicy,
  isLoopbackHost,
  rateLimits,
  securityHeaders,
  trustProxySetting,
} from "./http/security.js";
import { createApprovalRouter } from "./checkout/approval-router.js";
import { approvalSetupFromEnv, describeApproval, startApprovalServer } from "./checkout/approval-server.js";
import { persistenceFromEnv } from "./http/persist.js";
import { IFOOD_TRANSPORT } from "./security/net.js";
import { closeSharedBrowser } from "./security/browser-transport.js";

const PORT = Number(process.env.PORT ?? 3000);
const HOST = process.env.HOST ?? "127.0.0.1";
const PUBLIC_URL = (process.env.PUBLIC_URL ?? `http://localhost:${PORT}`).replace(/\/$/, "");
const JWT_SECRET_STR = process.env.MCP_JWT_SECRET;

if (!JWT_SECRET_STR || JWT_SECRET_STR.length < 32) {
  console.error("MCP_JWT_SECRET is required and must be at least 32 characters. Aborting.");
  process.exit(1);
}
checkPublicUrl(PUBLIC_URL);
const JWT_SECRET = new TextEncoder().encode(JWT_SECRET_STR);

const issuerUrl = new URL(PUBLIC_URL);
const resourceUrl = new URL("/mcp", PUBLIC_URL);

const approval = approvalSetupFromEnv(PUBLIC_URL);
const guard = approval.guard;

const provider = new iFoodOAuthProvider({
  issuerUrl,
  resourceUrl,
  loginPath: "/login",
  jwtSecret: JWT_SECRET,
  onUserLogout: (sub) => guard.forgetUser(sub),
});

const toolMap = new Map(toolDefinitions.map((t) => [t.name, t]));

const app = express();

app.disable("x-powered-by");
const trustProxy = trustProxySetting();
if (trustProxy !== undefined) app.set("trust proxy", trustProxy);

app.use(securityHeaders({ https: issuerUrl.protocol === "https:" }));
app.use(express.json({ limit: "1mb" }));

app.use((req, _res, next) => {
  const bodyMethod = (req.body as { method?: string } | undefined)?.method;
  console.log(
    `[http] ${req.method} ${req.path}${typeof bodyMethod === "string" ? ` rpc=${bodyMethod.slice(0, 40)}` : ""}${
      req.header("authorization") ? " auth=yes" : " auth=no"
    }`
  );
  next();
});

app.use(
  mcpAuthRouter({
    provider,
    issuerUrl,
    baseUrl: new URL(PUBLIC_URL),
    resourceServerUrl: resourceUrl,
    scopesSupported: ["mcp:tools"],
    resourceName: "iFood MCP",
  })
);

// "Entrar com o meu Chrome" hands over the session logged in on this PC's Chrome,
// so it only exists when the server itself is only reachable on this PC.
const chromeLogin = IFOOD_TRANSPORT === "browser" && isLoopbackHost(issuerUrl.hostname) && isLoopbackHost(HOST);
app.use(createLoginRouter(provider, { chromeLogin }));
// With APPROVAL_PUBLIC_URL the approval pages get their own listener (the one
// you expose to your phone); the MCP/OAuth server never leaves localhost.
if (approval.separate) startApprovalServer(approval);
else app.use(createApprovalRouter(guard, approval.passkeys));
approval.telegram?.start();

app.get("/healthz", (_req, res) => {
  res.json({ ok: true });
});

/* ----------------------------- MCP endpoint -------------------------- */

const resourceMetadataUrl = `${PUBLIC_URL}/.well-known/oauth-protected-resource${resourceUrl.pathname}`;
const bearerGuard = requireBearerAuth({
  verifier: provider,
  requiredScopes: [],
  resourceMetadataUrl,
});

function makeMcpServer(userSub: string): McpServer {
  const sessionProvider = new SessionTokenProvider(userSub, provider.userTokens);

  const mcp = new McpServer(
    { name: "@aol/ifood-mcp", version: "1.1.0" },
    { capabilities: { tools: {} } }
  );

  const low = mcp.server;

  low.setRequestHandler(ListToolsRequestSchema, async () => {
    const tools: Tool[] = toolDefinitions.map((def) => ({
      name: def.name,
      description: def.description,
      inputSchema: { type: "object" as const, ...def.inputSchema },
    }));
    return { tools };
  });

  low.setRequestHandler(CallToolRequestSchema, async (req: CallToolRequest) => {
    const def = toolMap.get(req.params.name);
    if (!def) {
      const r: CallToolResult = {
        content: [{ type: "text", text: `Unknown tool: ${req.params.name}` }],
        isError: true,
      };
      return r;
    }
    const args = (req.params.arguments as Record<string, unknown>) ?? {};
    console.log(`[mcp] tools/call name=${req.params.name}`);
    return executeTool(def, args, sessionProvider, { userKey: userSub, guard });
  });

  return mcp;
}

app.all("/mcp", bearerGuard, rateLimits.mcp, async (req, res) => {
  const auth = req.auth;
  const userSub = auth?.extra?.userSub as string | undefined;
  if (!userSub) {
    res.status(401).json({ error: "invalid_token", error_description: "missing sub" });
    return;
  }

  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  res.on("close", () => {
    transport.close().catch(() => {});
  });
  const server = makeMcpServer(userSub);
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
});

/* ------------------------ Saved login state --------------------------- */

const persistence = persistenceFromEnv(provider);
let restoredSessions = 0;
if (persistence) {
  restoredSessions = await persistence.load();
  persistence.attach();
}

/* ----------------------- Background maintenance ---------------------- */

startTokenRefreshLoop(provider.userTokens, 60_000);
setInterval(() => {
  provider.sweep();
  guard.sweep();
}, 5 * 60_000).unref();

/* -------------------------------- Listen ----------------------------- */

app.listen(PORT, HOST, () => {
  console.log(`iFood MCP remote listening on ${HOST}:${PORT}`);
  console.log(`  Public URL:     ${PUBLIC_URL}`);
  console.log(`  Resource (MCP): ${resourceUrl.href}`);
  console.log(`  Tools:          ${toolDefinitions.length}`);
  console.log(`  Allowed iFood accounts: ${ALLOWED_ACCOUNT_IDS.size || "NONE — every login will be refused until you set ALLOWED_IFOOD_ACCOUNT_IDS"}`);
  console.log(`  OAuth redirects: ${describeRedirectPolicy()}`);
  console.log(`  Checkout: ${describeApproval(approval)}`);
  console.log(
    `  Login state:    ${persistence ? `saved encrypted (${restoredSessions} iFood session(s) restored)` : "memory only (set IFOOD_TOKEN_ENCRYPTION_KEY to keep logins across restarts)"}`
  );
  console.log(`  iFood transport: ${IFOOD_TRANSPORT === "browser" ? "Chrome page (Cloudflare-friendly)" : "direct HTTPS"}`);
  if (IFOOD_TRANSPORT === "browser") {
    console.log(
      `  Login via Chrome: ${chromeLogin ? "on (button on the login page; sessions follow the iFood login in Chrome)" : "off (server is not localhost-only)"}`
    );
  }
  if (IFOOD_TRANSPORT === "browser") {
    // Chrome is only touched when a tool call (or the login page) needs it: connecting
    // at startup would pop up "Allow remote debugging?" and iFood's bot check while
    // nobody is using the bot.
    console.log("  Chrome:         connects on the first iFood call (nothing happens in it until then)");
  }
});

async function shutdown(): Promise<void> {
  approval.telegram?.stop();
  await persistence?.flush().catch(() => {});
  await closeSharedBrowser().catch(() => {});
  process.exit(0);
}
process.on("SIGTERM", () => void shutdown());
process.on("SIGINT", () => void shutdown());
