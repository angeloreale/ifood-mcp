/**
 * /login — two-step OTP flow that drives iFood's OTP authentication endpoints
 * and mints an OAuth 2.1 authorization code for the waiting MCP client.
 *
 *   1. GET  /login                — consent + identifier (email or phone) + channel
 *   2. POST /login/start          — calls iFood /authorization-codes (sends OTP)
 *   3. GET  /login/verify         — 6-digit OTP entry form
 *   4. POST /login/verify         — exchanges OTP → JWT pair, mints auth code, redirects
 *
 * Hardening:
 *   - only iFood accounts listed in ALLOWED_IFOOD_ACCOUNT_IDS can finish a login;
 *   - per-IP + global rate limits on OTP sending, per-IP limits on code entry,
 *     and per-flow attempt caps;
 *   - error messages live in the server-side flow, never in the URL;
 *   - the "paste tokens" fallback is off unless ENABLE_TOKEN_PASTE=1, and pasted
 *     tokens are verified with iFood before being trusted.
 *   - "Entrar com o meu Chrome" (POST /login/chrome) only exists in Chrome mode on a
 *     localhost server, only answers direct requests from this machine (no proxy
 *     headers, same-origin form), and its tokens are verified with iFood too.
 */

import express, { Router, type Request, type Response } from "express";

import type { iFoodOAuthProvider } from "./provider.js";
import type { PendingAuthFlow } from "./store.js";
import {
  authenticateOtp,
  exchangeOtpCode,
  lookupChallengeEmail,
  parsePhoneBR,
  requestOtpCode,
  type OtpChannel,
  type Phone,
} from "./ifood-auth.js";
import { alertBox, escapeHtml, page } from "./ui.js";
import { ALLOWED_ACCOUNT_IDS, isAccountAllowed, noStore, rateLimits } from "./security.js";
import { checkCustomerMe } from "../index.js";
import { redactSecretString } from "../security/net.js";
import { browserTransportFromEnv } from "../security/browser-transport.js";
import { browserSessionMessage, readBrowserSession, type IfoodCookieSource } from "../security/browser-session.js";

const MAX_OTP_SENDS_PER_FLOW = 3;
const MAX_VERIFY_ATTEMPTS_PER_FLOW = 5;
const PASTE_ENABLED = process.env.ENABLE_TOKEN_PASTE === "1";

function decodeJwtPayload(token: string): { sub?: string; exp?: number } {
  try {
    const [, payloadB64] = token.split(".");
    return JSON.parse(Buffer.from(payloadB64, "base64url").toString());
  } catch {
    return {};
  }
}

function isPhoneInput(s: string): boolean {
  return /\d/.test(s) && !s.includes("@");
}

function errMessage(err: unknown, fallback: string): string {
  return redactSecretString(err instanceof Error ? err.message : fallback).slice(0, 300);
}

const expiredPage = () =>
  page(
    `<h1>Link expirado</h1>
     <p class="sub">O fluxo de autorização expirou ou não foi encontrado. Reconecte seu cliente MCP e tente novamente.</p>`
  );

const tooManyPage = (extra = "Reconecte seu cliente MCP para começar de novo.") =>
  page(`<h1>Muitas tentativas</h1><p class="sub">${escapeHtml(extra)}</p>`);

export type LoginRouterOptions = {
  /** Show "Entrar com o meu Chrome": only for IFOOD_TRANSPORT=browser on a localhost server. */
  chromeLogin?: boolean;
  /** Where the Chrome login reads the iFood cookies from (tests). */
  cookieSource?: () => IfoodCookieSource;
};

const LOOPBACK_ADDR = new Set(["127.0.0.1", "::1", "::ffff:127.0.0.1"]);
const LOOPBACK_NAMES = new Set(["localhost", "127.0.0.1", "[::1]"]);

function hostnameOf(hostHeader: string): string {
  return hostHeader.startsWith("[") ? hostHeader.slice(0, hostHeader.indexOf("]") + 1) : hostHeader.split(":")[0];
}

/**
 * The Chrome login hands over the session of whoever is logged in on this PC's
 * Chrome, so it only answers a person sitting at this PC: a direct connection
 * from loopback, addressed to localhost, with no proxy in between, posted by our
 * own page in a browser.
 *
 * "Our own page" is proven by Sec-Fetch-Site: same-origin, which browsers set
 * themselves and pages cannot forge. Origin can't be used alone: our pages send
 * Referrer-Policy: no-referrer, so the browser posts the form with Origin: null.
 *
 * Returns the reason it was refused, or null when the request is fine.
 */
export function directLocalRefusal(req: Request): string | null {
  if (!LOOPBACK_ADDR.has(req.socket.remoteAddress ?? "")) return "not from loopback";
  const h = req.headers;
  if (h["x-forwarded-for"] || h["forwarded"] || h["x-real-ip"] || h["x-forwarded-host"]) return "came through a proxy";
  if (!LOOPBACK_NAMES.has(hostnameOf(String(h.host ?? "")).toLowerCase())) return "Host is not localhost";
  if (h["sec-fetch-site"] !== "same-origin") return `Sec-Fetch-Site is ${h["sec-fetch-site"] ?? "missing"}`;
  const origin = h.origin;
  if (origin !== undefined && origin !== "null") {
    try {
      if (!LOOPBACK_NAMES.has(new URL(String(origin)).hostname.toLowerCase())) return "Origin is not localhost";
    } catch {
      return "Origin is not a URL";
    }
  }
  return null;
}

export function createLoginRouter(provider: iFoodOAuthProvider, opts: LoginRouterOptions = {}): Router {
  const chromeLogin = opts.chromeLogin === true;
  const cookieSource = opts.cookieSource ?? (() => browserTransportFromEnv());
  const router = Router();
  const form = express.urlencoded({ extended: false, limit: "16kb" });

  router.use("/login", noStore);

  /** Store an error on the flow and redirect to a step (no user text in URLs). */
  function backWithError(
    res: Response,
    flowId: string,
    message: string,
    step: "start" | "verify" | "email" | "paste" = "start"
  ) {
    provider.pending.update(flowId, { flash: message });
    const path = step === "start" ? "/login" : `/login/${step}`;
    res.redirect(302, `${path}?authFlow=${encodeURIComponent(flowId)}`);
  }

  function takeFlash(flowId: string): string {
    const f = provider.pending.get(flowId);
    const msg = f?.flash ?? "";
    if (msg) provider.pending.update(flowId, { flash: undefined });
    return msg;
  }

  /** Count an attempt on the flow; returns false (and kills the flow) when over the cap. */
  function countAttempt(flowId: string, flow: PendingAuthFlow, field: "otpSends" | "verifyAttempts", max: number) {
    const n = (flow[field] ?? 0) + 1;
    if (n > max) {
      provider.pending.delete(flowId);
      return false;
    }
    provider.pending.update(flowId, { [field]: n });
    return true;
  }

  function clientLabel(flow: PendingAuthFlow): { name: string; redirectHost: string } {
    const client = provider.clientsStore.getClient(flow.clientId);
    let redirectHost = "";
    try {
      redirectHost = new URL(flow.redirectUri).host;
    } catch {
      // ignore
    }
    return { name: client?.client_name || flow.clientId, redirectHost };
  }

  // Dev-only preview route (explicit opt-in, never in production)
  if (process.env.NODE_ENV !== "production" && process.env.ENABLE_LOGIN_PREVIEW === "1") {
    router.get("/login/preview", rateLimits.pages, (_req, res) => {
      const flow = provider.pending.create({
        clientId: "preview-client",
        redirectUri: "http://localhost:3000/preview-callback",
        scopes: ["mcp:tools"],
        codeChallenge: "preview",
        state: "preview",
      });
      res.redirect(`/login?authFlow=${flow.flowId}`);
    });
  }

  /* ---------------- step 1: consent + identifier + channel ---------------- */

  router.get("/login", rateLimits.pages, (req, res) => {
    const flowId = typeof req.query.authFlow === "string" ? req.query.authFlow : "";
    const flow = flowId ? provider.pending.get(flowId) : undefined;
    if (!flow) {
      res.status(400).send(expiredPage());
      return;
    }
    const err = takeFlash(flowId);
    const { name, redirectHost } = clientLabel(flow);

    res.send(
      page(`
        <h1>Conectar ao iFood</h1>
        <p class="sub">O aplicativo <strong>${escapeHtml(name)}</strong> quer acessar sua conta iFood${
          redirectHost ? ` e vai receber o acesso em <span class="echo">${escapeHtml(redirectHost)}</span>` : ""
        }. Só continue se foi você quem iniciou esta conexão.</p>

        ${err ? alertBox("error", err) : ""}

        ${
          chromeLogin
            ? `<form method="post" action="/login/chrome" novalidate>
          <input type="hidden" name="authFlow" value="${escapeHtml(flow.flowId)}"/>
          <button class="btn" type="submit">
            <span class="spinner"></span>
            <span>Entrar com o meu Chrome</span>
          </button>
          <p class="field-hint">Usa a conta que já está logada no iFood do seu Chrome, aqui no PC. Nada é copiado nem colado, e os tokens não saem deste computador.</p>
        </form>
        <p class="sub">Ou entre com um código:</p>`
            : ""
        }

        <form method="post" action="/login/start" novalidate>
          <input type="hidden" name="authFlow" value="${escapeHtml(flow.flowId)}"/>

          <div class="field">
            <label class="field-label" for="identifier">E-mail ou telefone</label>
            <input class="field-input" id="identifier" name="identifier" required autofocus
              placeholder="ex: voce@gmail.com ou (11) 99999-0000"
              autocomplete="username"
              value="${escapeHtml(flow.identifier ?? "")}"/>
            <p class="field-hint">Mesmo e-mail/telefone usado no app do iFood.</p>
          </div>

          <div class="field-label">Receber código por</div>
          <div class="channels">
            <div class="channel-opt"><input type="radio" id="ch-w" name="channel" value="WHATSAPP" checked/><label for="ch-w">WhatsApp</label></div>
            <div class="channel-opt"><input type="radio" id="ch-s" name="channel" value="SMS"/><label for="ch-s">SMS</label></div>
            <div class="channel-opt"><input type="radio" id="ch-e" name="channel" value="EMAIL"/><label for="ch-e">E-mail</label></div>
          </div>

          <button class="btn" type="submit">
            <span class="spinner"></span>
            <span>Enviar código</span>
          </button>
        </form>

        ${
          PASTE_ENABLED
            ? `<a class="footer-link" href="/login/paste?authFlow=${escapeHtml(flow.flowId)}">já tenho os tokens (avançado)</a>`
            : ""
        }`)
    );
  });

  /* ---------------- step 2: send OTP ---------------- */

  router.post("/login/start", rateLimits.otpSendPerIp, rateLimits.otpSendGlobal, form, async (req, res) => {
    const { authFlow, identifier, channel } = req.body ?? {};
    if (typeof authFlow !== "string" || typeof identifier !== "string" || typeof channel !== "string") {
      res.status(400).send(expiredPage());
      return;
    }
    const flow = provider.pending.get(authFlow);
    if (!flow) {
      res.status(400).send(expiredPage());
      return;
    }
    if (!countAttempt(authFlow, flow, "otpSends", MAX_OTP_SENDS_PER_FLOW)) {
      res.status(429).send(tooManyPage());
      return;
    }

    const trimmed = identifier.trim().slice(0, 254);
    if (!trimmed) {
      backWithError(res, authFlow, "Informe seu e-mail ou telefone.");
      return;
    }
    if (!["EMAIL", "SMS", "WHATSAPP"].includes(channel)) {
      backWithError(res, authFlow, "Canal de OTP inválido.");
      return;
    }

    let phone: Phone | undefined;
    let email: string | undefined;
    if (isPhoneInput(trimmed)) {
      const parsed = parsePhoneBR(trimmed);
      if (!parsed) {
        backWithError(res, authFlow, "Telefone inválido. Use formato BR, ex: (11) 99999-0000.");
        return;
      }
      phone = parsed;
    } else {
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed)) {
        backWithError(res, authFlow, "E-mail inválido.");
        return;
      }
      email = trimmed.toLowerCase();
    }

    if (channel === "EMAIL" && !email) {
      backWithError(res, authFlow, "Para canal E-mail, informe um e-mail.");
      return;
    }
    if (channel !== "EMAIL" && !phone) {
      backWithError(res, authFlow, "Para canal SMS/WhatsApp, informe um telefone.");
      return;
    }

    try {
      const { key } = await requestOtpCode({
        channel: channel as OtpChannel,
        email,
        phone,
        deviceId: flow.deviceId,
        sessionId: flow.sessionId,
      });
      provider.pending.update(authFlow, {
        otpKey: key,
        identifier: trimmed,
        otpChannel: channel,
        resolvedEmail: email,
        verifyAttempts: 0,
      });
      res.redirect(302, `/login/verify?authFlow=${encodeURIComponent(authFlow)}`);
    } catch (err: unknown) {
      const r = (err as { response?: { status?: number; data?: unknown } }).response;
      if (r) {
        const body = (typeof r.data === "string" ? r.data : JSON.stringify(r.data ?? "")).replace(/[\w.+-]+@[\w.-]+/g, "<email>").slice(0, 300);
        console.error(`[login] OTP send refused by iFood: status=${r.status} body=${redactSecretString(body)}`);
      }
      backWithError(
        res,
        authFlow,
        r?.status === 428
          ? "O iFood exigiu uma verificação extra (captcha) para mandar o código, que só o site dele consegue fazer. Use \"já tenho os tokens (avançado)\" para entrar."
          : `iFood: ${errMessage(err, "falha ao enviar código")}`
      );
    }
  });

  /* ---------------- step 3: OTP entry form ---------------- */

  router.get("/login/verify", rateLimits.pages, (req, res) => {
    const flowId = typeof req.query.authFlow === "string" ? req.query.authFlow : "";
    const flow = flowId ? provider.pending.get(flowId) : undefined;
    if (!flow || !flow.otpKey) {
      res.redirect(302, `/login?authFlow=${encodeURIComponent(flowId)}`);
      return;
    }
    const err = takeFlash(flowId);

    res.send(
      page(`
        <h1>Digite o código</h1>
        <p class="sub">Enviamos um código de 6 dígitos por <strong>${escapeHtml(
          flow.otpChannel ?? "OTP"
        )}</strong> para <span class="echo">${escapeHtml(flow.identifier ?? "")}</span>.</p>

        ${err ? alertBox("error", err) : ""}

        <form method="post" action="/login/verify" novalidate>
          <input type="hidden" name="authFlow" value="${escapeHtml(flow.flowId)}"/>
          <div class="field">
            <label class="field-label" for="authCode">Código</label>
            <input class="field-input code" id="authCode" name="authCode" required
              inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code"
              placeholder="••••••"/>
          </div>
          <button class="btn" type="submit">
            <span class="spinner"></span>
            <span>Verificar e conectar</span>
          </button>
        </form>

        <a class="footer-link" href="/login?authFlow=${escapeHtml(flow.flowId)}">voltar</a>`)
    );
  });

  /* ---------------- step 4: exchange OTP → JWT, mint auth code ---------------- */

  router.post("/login/verify", rateLimits.loginVerify, form, async (req, res) => {
    const { authFlow, authCode } = req.body ?? {};
    if (typeof authFlow !== "string" || typeof authCode !== "string") {
      res.status(400).send(expiredPage());
      return;
    }
    const flow = provider.pending.get(authFlow);
    if (!flow || !flow.otpKey) {
      res.status(400).send(expiredPage());
      return;
    }
    if (!countAttempt(authFlow, flow, "verifyAttempts", MAX_VERIFY_ATTEMPTS_PER_FLOW)) {
      res.status(429).send(tooManyPage("Código errado muitas vezes. Reconecte seu cliente MCP para começar de novo."));
      return;
    }

    const code = authCode.replace(/\D/g, "");
    if (code.length !== 6) {
      backWithError(res, authFlow, "Código deve ter 6 dígitos.", "verify");
      return;
    }

    try {
      const { otpToken } = await exchangeOtpCode({
        key: flow.otpKey,
        authCode: code,
        deviceId: flow.deviceId,
        sessionId: flow.sessionId,
      });

      // If the user identified by phone, ask iFood for the masked email and
      // redirect to a "type your full email" page. iFood requires the real
      // email in step 5 — the masked form does NOT work.
      let email = flow.resolvedEmail;
      if (!email) {
        const r = await lookupChallengeEmail({
          otpToken,
          deviceId: flow.deviceId,
          sessionId: flow.sessionId,
        });
        if (r.email.includes("*")) {
          provider.pending.update(authFlow, { otpToken, maskedEmail: r.email, verifyAttempts: 0 });
          res.redirect(302, `/login/email?authFlow=${encodeURIComponent(authFlow)}`);
          return;
        }
        email = r.email;
      }

      await completeAuthentication(res, authFlow, flow, otpToken, email);
    } catch (err: unknown) {
      backWithError(res, authFlow, `iFood: ${errMessage(err, "falha na verificação")}`, "verify");
    }
  });

  /* ---------------- step 4b: email challenge (phone-identified users) ---------------- */

  router.get("/login/email", rateLimits.pages, (req, res) => {
    const flowId = typeof req.query.authFlow === "string" ? req.query.authFlow : "";
    const flow = flowId ? provider.pending.get(flowId) : undefined;
    if (!flow || !flow.otpToken) {
      res.redirect(302, `/login?authFlow=${encodeURIComponent(flowId)}`);
      return;
    }
    const err = takeFlash(flowId);
    const masked = flow.maskedEmail ?? "";

    res.send(
      page(`
        <h1>Confirme seu e-mail</h1>
        <p class="sub">O iFood pediu o e-mail completo da conta. A dica é <span class="echo">${escapeHtml(
          masked
        )}</span>.</p>

        ${err ? alertBox("error", err) : ""}

        <form method="post" action="/login/email" novalidate>
          <input type="hidden" name="authFlow" value="${escapeHtml(flow.flowId)}"/>
          <div class="field">
            <label class="field-label" for="email">E-mail completo</label>
            <input class="field-input" id="email" name="email" type="email" required autofocus
              placeholder="voce@gmail.com" autocomplete="email"/>
            <p class="field-hint">Digite o e-mail exatamente como cadastrado no iFood.</p>
          </div>
          <button class="btn" type="submit">
            <span class="spinner"></span>
            <span>Conectar</span>
          </button>
        </form>

        <a class="footer-link" href="/login?authFlow=${escapeHtml(flow.flowId)}">recomeçar</a>`)
    );
  });

  router.post("/login/email", rateLimits.loginVerify, form, async (req, res) => {
    const { authFlow, email } = req.body ?? {};
    if (typeof authFlow !== "string" || typeof email !== "string") {
      res.status(400).send(expiredPage());
      return;
    }
    const flow = provider.pending.get(authFlow);
    if (!flow || !flow.otpToken) {
      res.redirect(302, `/login?authFlow=${encodeURIComponent(authFlow)}`);
      return;
    }
    if (!countAttempt(authFlow, flow, "verifyAttempts", MAX_VERIFY_ATTEMPTS_PER_FLOW)) {
      res.status(429).send(tooManyPage());
      return;
    }

    const trimmed = email.trim().toLowerCase().slice(0, 254);
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed)) {
      backWithError(res, authFlow, "E-mail inválido.", "email");
      return;
    }

    try {
      await completeAuthentication(res, authFlow, flow, flow.otpToken, trimmed);
    } catch (err: unknown) {
      backWithError(res, authFlow, `iFood: ${errMessage(err, "falha na verificação")}`, "email");
    }
  });

  /* ---------------- helpers: allowlist + mint auth code + redirect ---------------- */

  function rejectAccount(res: Response, authFlow: string, accountId: string) {
    provider.pending.delete(authFlow);
    console.warn(`[security] login refused for iFood account ${accountId} (not in ALLOWED_IFOOD_ACCOUNT_IDS)`);
    res.status(403).send(
      page(`
        <h1>Conta não autorizada</h1>
        <p class="sub">Esta conta iFood não está liberada neste servidor MCP.</p>
        <p class="sub">Se você é o dono do servidor, adicione o ID abaixo em <code>ALLOWED_IFOOD_ACCOUNT_IDS</code> no <code>.env</code>, reinicie o servidor e conecte de novo:</p>
        <p class="sub"><span class="echo">${escapeHtml(accountId)}</span></p>
        ${ALLOWED_ACCOUNT_IDS.size === 0 ? alertBox("error", "Nenhuma conta está liberada ainda (ALLOWED_IFOOD_ACCOUNT_IDS vazio).") : ""}`)
    );
  }

  function finishLogin(
    res: Response,
    authFlow: string,
    flow: PendingAuthFlow,
    sub: string,
    tokens: { accessToken: string; refreshToken: string; accountId: string },
    ids: { deviceId?: string; sessionId?: string } = {}
  ) {
    provider.userTokens.set(sub, {
      ...tokens,
      deviceId: ids.deviceId || flow.deviceId,
      sessionId: ids.sessionId || flow.sessionId,
    });

    const ac = provider.codes.create({
      clientId: flow.clientId,
      redirectUri: flow.redirectUri,
      codeChallenge: flow.codeChallenge,
      scopes: flow.scopes,
      resource: flow.resource,
      userSub: sub,
    });
    provider.pending.delete(authFlow);
    console.log(`[audit] login_ok account=${tokens.accountId.slice(0, 8)} client=${flow.clientId}`);

    const redirect = new URL(flow.redirectUri);
    redirect.searchParams.set("code", ac.code);
    if (flow.state) redirect.searchParams.set("state", flow.state);
    res.redirect(302, redirect.toString());
  }

  async function completeAuthentication(
    res: Response,
    authFlow: string,
    flow: PendingAuthFlow,
    otpToken: string,
    email: string
  ): Promise<void> {
    const { accessToken, refreshToken, accountId } = await authenticateOtp({
      otpToken,
      email,
      deviceId: flow.deviceId,
      sessionId: flow.sessionId,
    });

    const sub = decodeJwtPayload(accessToken).sub || accountId;
    if (!isAccountAllowed(sub, accountId)) {
      rejectAccount(res, authFlow, accountId || sub);
      return;
    }
    finishLogin(res, authFlow, flow, sub, { accessToken, refreshToken, accountId });
  }

  /* ---------------- "Entrar com o meu Chrome" (Chrome mode, localhost only) ---------------- */

  if (chromeLogin) {
    router.post("/login/chrome", rateLimits.loginVerify, form, async (req, res) => {
      const refusal = directLocalRefusal(req);
      if (refusal) {
        console.warn(`[security] chrome login refused: ${refusal}`);
        res.status(403).send(page(`<h1>Não permitido</h1><p class="sub">Entrar com o Chrome só funciona no próprio PC do servidor, pelo endereço localhost.</p>`));
        return;
      }
      const { authFlow } = req.body ?? {};
      if (typeof authFlow !== "string") {
        res.status(400).send(expiredPage());
        return;
      }
      const flow = provider.pending.get(authFlow);
      if (!flow) {
        res.status(400).send(expiredPage());
        return;
      }
      if (!countAttempt(authFlow, flow, "verifyAttempts", MAX_VERIFY_ATTEMPTS_PER_FLOW)) {
        res.status(429).send(tooManyPage());
        return;
      }

      const r = await readBrowserSession(cookieSource());
      if (!r.ok) {
        if (r.reason === "not-allowed" && r.accountId) {
          rejectAccount(res, authFlow, r.accountId);
          return;
        }
        backWithError(res, authFlow, browserSessionMessage(r));
        return;
      }
      const s = r.session;
      // The cookie is only a claim until iFood accepts the token.
      const check = await checkCustomerMe(s.accessToken, {
        accountId: s.accountId,
        deviceId: s.deviceId || flow.deviceId,
        sessionId: s.sessionId || flow.sessionId,
      });
      if (!check.ok) {
        backWithError(
          res,
          authFlow,
          check.cloudflare
            ? "O iFood pediu a verificação de segurança (Cloudflare). Resolva na aba do iFood no Chrome e clique de novo."
            : `O iFood recusou o login do Chrome (HTTP ${check.status ?? "sem resposta"}). Entre de novo em www.ifood.com.br no Chrome e tente outra vez.`
        );
        return;
      }
      console.log(`[audit] chrome_login account=${s.accountId.slice(0, 8)}`);
      finishLogin(
        res,
        authFlow,
        flow,
        s.accountId,
        { accessToken: s.accessToken, refreshToken: s.refreshToken, accountId: s.accountId },
        { deviceId: s.deviceId, sessionId: s.sessionId }
      );
    });
  }

  /* ---------------- fallback: paste tokens (advanced, opt-in) ---------------- */

  if (!PASTE_ENABLED) return router;

  router.get("/login/paste", rateLimits.pages, (req, res) => {
    const flowId = typeof req.query.authFlow === "string" ? req.query.authFlow : "";
    const flow = flowId ? provider.pending.get(flowId) : undefined;
    if (!flow) {
      res.status(400).send(expiredPage());
      return;
    }
    const err = takeFlash(flowId);

    res.send(
      page(`
        <h1>Colar tokens</h1>
        <p class="sub">Modo avançado: cole os JWTs extraídos do DevTools (header <code>authorization</code> + cookie <code>aRefreshToken</code>). O token é conferido com o iFood antes de ser aceito.</p>

        ${err ? alertBox("error", err) : ""}

        <form method="post" action="/login/paste" novalidate>
          <input type="hidden" name="authFlow" value="${escapeHtml(flow.flowId)}"/>
          <div class="field">
            <label class="field-label" for="accessToken">Access Token <span style="color:var(--primary)">*</span></label>
            <textarea class="field-input token" id="accessToken" name="accessToken" required autofocus rows="3" placeholder="eyJraWQi..."></textarea>
          </div>
          <div class="field">
            <label class="field-label" for="refreshToken">Refresh Token <span style="color:var(--ink-muted)">(opcional)</span></label>
            <textarea class="field-input token" id="refreshToken" name="refreshToken" rows="3" placeholder="eyJraWQi..."></textarea>
          </div>
          <button class="btn" type="submit">
            <span class="spinner"></span>
            <span>Conectar</span>
          </button>
        </form>

        <a class="footer-link" href="/login?authFlow=${escapeHtml(flow.flowId)}">voltar ao login normal</a>`)
    );
  });

  router.post("/login/paste", rateLimits.loginVerify, form, async (req, res) => {
    const { authFlow, accessToken, refreshToken } = req.body ?? {};
    if (typeof authFlow !== "string" || typeof accessToken !== "string") {
      res.status(400).send(expiredPage());
      return;
    }
    const flow = provider.pending.get(authFlow);
    if (!flow) {
      res.status(400).send(expiredPage());
      return;
    }
    if (!countAttempt(authFlow, flow, "verifyAttempts", MAX_VERIFY_ATTEMPTS_PER_FLOW)) {
      res.status(429).send(tooManyPage());
      return;
    }

    const token = accessToken.trim().replace(/^Bearer\s+/i, "");
    if (!token) {
      backWithError(res, authFlow, "Access token vazio.", "paste");
      return;
    }

    const { sub, exp } = decodeJwtPayload(token);
    if (!sub) {
      backWithError(res, authFlow, "Token inválido — campo 'sub' ausente.", "paste");
      return;
    }
    if (exp && exp < Math.floor(Date.now() / 1000)) {
      backWithError(res, authFlow, "Access token expirado.", "paste");
      return;
    }
    if (!isAccountAllowed(sub)) {
      rejectAccount(res, authFlow, sub);
      return;
    }
    // The JWT payload is unverified until iFood accepts the token — never trust `sub` before that.
    const check = await checkCustomerMe(token, { accountId: sub, deviceId: flow.deviceId, sessionId: flow.sessionId });
    if (!check.ok) {
      backWithError(
        res,
        authFlow,
        check.cloudflare
          ? "O anti-bot (Cloudflare) do iFood bloqueou o servidor antes de conferir o token. O token pode estar certo, mas o servidor não consegue falar com o iFood daqui."
          : `O iFood recusou este token (HTTP ${check.status ?? "sem resposta"}). Confira se copiou o token inteiro e se ele não expirou.`,
        "paste"
      );
      return;
    }

    finishLogin(res, authFlow, flow, sub, {
      accessToken: token,
      refreshToken: typeof refreshToken === "string" ? refreshToken.trim() : "",
      accountId: sub,
    });
  });

  return router;
}
