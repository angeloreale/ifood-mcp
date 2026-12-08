/**
 * The human-only pages:
 *   /checkout/approve/:id   review and approve a purchase
 *   /checkout/passkeys      register Face ID / Touch ID passkeys
 *
 * Everything shown here is computed by the server from iFood's own cart
 * response (not from text the bot wrote). Approving needs a passkey (Face ID)
 * or, until the first passkey is registered, the approval PIN. The bot has
 * neither.
 */

import express, { Router, type Request, type Response } from "express";

import { alertBox, escapeHtml, page } from "../http/ui.js";
import { noStore, rateLimits, sameOriginOnly } from "../http/security.js";
import { formatBRL, type Approval, type CheckoutGuard } from "./guard.js";
import type { PasskeyService } from "./passkeys.js";

const ID_RE = /^[a-f0-9]{32}$/;

const STATUS_TEXT: Record<Approval["status"], string> = {
  pending: "aguardando sua aprovação",
  approved: "aprovada — aguardando o bot finalizar",
  rejected: "recusada",
  expired: "expirada",
  invalidated: "invalidada",
  used: "em processamento",
  succeeded: "pedido realizado",
  failed: "falhou ao finalizar",
};

const opts = {
  title: "iFood MCP · Aprovar compra",
  scope: "MCP · Aprovação de compra",
  footer: "A compra só é feita depois que você aprovar com Face ID ou PIN",
  passkeyScript: true,
};
const pkOpts = { ...opts, title: "iFood MCP · Passkeys", scope: "MCP · Face ID para aprovar compras" };

function money(a: Approval, raw: number | undefined): string {
  if (raw === undefined) return "";
  return formatBRL(a.summary.amountUnit === "centavos" ? raw / 100 : raw);
}

function renderSummary(a: Approval): string {
  const s = a.summary;
  const rows = s.items
    .map(
      (i) => `<tr>
        <td class="num">${escapeHtml(String(i.quantity))}×</td>
        <td>${escapeHtml(i.name ?? i.ids[0] ?? "item")}${
          i.details?.length ? `<span class="det">${i.details.map(escapeHtml).join(" · ")}</span>` : ""
        }</td>
        <td class="num">${escapeHtml(money(a, i.totalPrice ?? (i.unitPrice !== undefined ? i.unitPrice * i.quantity : undefined)))}</td>
      </tr>`
    )
    .join("");

  const kv: string[] = [];
  if (s.merchantName || s.merchantId) kv.push(`<b>Loja:</b> ${escapeHtml(s.merchantName ?? s.merchantId ?? "")}`);
  if (s.address) kv.push(`<b>Entrega em:</b> ${escapeHtml(s.address)}`);
  if (s.deliveryMethod) kv.push(`<b>Entrega:</b> ${escapeHtml(s.deliveryMethod)}`);
  if (s.payment?.length) kv.push(`<b>Pagamento:</b> ${s.payment.map(escapeHtml).join("; ")}`);
  kv.push(`<b>Carrinho:</b> <code>${escapeHtml(a.cartId)}</code>`);

  return `
    ${s.warnings.map((w) => alertBox("warn", w)).join("")}
    <p class="kv">${kv.join("<br/>")}</p>
    <table class="items">
      <thead><tr><th>Qtd</th><th>Item${s.itemsSource === "bot-declared" ? " (declarado pelo bot)" : ""}</th><th class="num">Valor</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>
    <div class="total"><span class="label">Total a pagar</span><span class="value">${escapeHtml(formatBRL(s.expectedTotal))}</span></div>
    <details class="raw"><summary>Ver carrinho completo retornado pelo iFood</summary><pre>${escapeHtml(s.cartJson)}</pre></details>
    <details class="raw"><summary>Ver dados de pagamento enviados</summary><pre>${escapeHtml(s.paymentJson)}</pre></details>`;
}


function deviceLabel(ua: string | undefined): string {
  const u = ua ?? "";
  const kind = /iPhone/.test(u)
    ? "iPhone"
    : /iPad/.test(u)
      ? "iPad"
      : /Android/.test(u)
        ? "Android"
        : /Macintosh/.test(u)
          ? "Mac"
          : /Windows/.test(u)
            ? "Windows"
            : /Linux/.test(u)
              ? "Linux"
              : "aparelho";
  return `${kind} · ${new Date().toLocaleDateString("pt-BR", { timeZone: "America/Sao_Paulo" })}`;
}

function jsonError(res: Response, status: number, error: string) {
  res.status(status).json({ error });
}

function passkeyButton(attrs: string, label: string): string {
  return `<div id="pk" ${attrs}>
      <button class="btn" id="pk-btn" type="button"><span class="spinner"></span><span>${escapeHtml(label)}</span></button>
      <p id="pk-msg" class="pk-msg" role="status"></p>
    </div>`;
}

export function createApprovalRouter(guard: CheckoutGuard, passkeys?: PasskeyService): Router {
  const router = Router();
  const form = express.urlencoded({ extended: false, limit: "4kb" });
  const json = express.json({ limit: "64kb" });

  router.use(sameOriginOnly);

  /* ------------------------------ approve ------------------------------ */

  router.get("/checkout/approve/:id", rateLimits.pages, noStore, (req, res) => {
    const id = String(req.params.id);
    const a = ID_RE.test(id) ? guard.get(id) : undefined;
    if (!a) {
      res.status(404).send(page(`<h1>Aprovação não encontrada</h1><p class="sub">O link é inválido ou expirou.</p>`, opts));
      return;
    }
    if (a.status !== "pending") {
      res.send(
        page(
          `<h1>Compra ${escapeHtml(STATUS_TEXT[a.status])}</h1>
           ${a.reason ? `<p class="sub">${escapeHtml(a.reason)}</p>` : ""}
           ${a.status === "approved" ? alertBox("success", "Pode voltar para a conversa: o bot já pode finalizar o pedido.") : ""}
           ${renderSummary(a)}`,
          opts
        )
      );
      return;
    }
    const mins = Math.max(0, Math.round((a.expiresAt - Date.now() / 1000) / 60));
    const total = formatBRL(a.summary.expectedTotal);
    let approveBlock: string;
    if (passkeys?.required) {
      approveBlock = passkeyButton(`data-mode="approve" data-id="${escapeHtml(a.id)}"`, `Aprovar ${total} com Face ID`);
    } else if (guard.pinApprovalAllowed) {
      approveBlock = `
         <form method="post" action="/checkout/approve/${escapeHtml(a.id)}" novalidate>
           <div class="field">
             <label class="field-label" for="pin">PIN de aprovação</label>
             <input class="field-input code" id="pin" name="pin" type="password" required autocomplete="off" inputmode="numeric"/>
             <p class="field-hint">Nunca passe esse PIN para o bot.${
               passkeys ? ` Para aprovar com Face ID em vez de PIN, <a href="/checkout/passkeys">cadastre uma passkey</a>.` : ""
             }</p>
           </div>
           <button class="btn" type="submit"><span class="spinner"></span><span>Aprovar compra de ${escapeHtml(total)}</span></button>
         </form>`;
    } else {
      approveBlock = alertBox("error", "Checkout está desativado neste servidor.");
    }
    res.send(
      page(
        `<h1>Autorizar compra</h1>
         <p class="sub">Seu bot preparou este pedido. Confira os itens e o valor. Nada é cobrado sem a sua aprovação. Este link expira em ~${mins} min.</p>
         ${renderSummary(a)}
         ${approveBlock}
         <form method="post" action="/checkout/reject/${escapeHtml(a.id)}" style="margin-top:10px">
           <button class="btn secondary" type="submit"><span class="spinner"></span><span>Recusar</span></button>
         </form>`,
        opts
      )
    );
  });

  router.post("/checkout/approve/:id", rateLimits.approvalPost, noStore, form, (req, res) => {
    const id = String(req.params.id);
    const pin = typeof req.body?.pin === "string" ? req.body.pin : "";
    if (!ID_RE.test(id)) {
      res.status(404).send(page(`<h1>Aprovação não encontrada</h1>`, opts));
      return;
    }
    const err = guard.approve(id, pin);
    if (err) {
      const a = guard.get(id);
      const retry = a?.status === "pending";
      res.status(400).send(
        page(
          `<h1>Não aprovado</h1>${alertBox("error", err)}
           ${retry ? `<a class="footer-link" href="/checkout/approve/${escapeHtml(id)}">tentar novamente</a>` : ""}`,
          opts
        )
      );
      return;
    }
    const a = guard.get(id)!;
    res.send(
      page(
        `<h1>Compra autorizada ✅</h1>
         ${alertBox("success", `Você autorizou ${formatBRL(a.summary.expectedTotal)}. O bot já pode finalizar o pedido (vale por 10 minutos, uma única vez).`)}
         ${renderSummary(a)}`,
        opts
      )
    );
  });

  router.post("/checkout/reject/:id", rateLimits.approvalPost, noStore, form, (req, res) => {
    const id = String(req.params.id);
    const err = ID_RE.test(id) ? guard.reject(id) : "Aprovação não encontrada.";
    res.status(err ? 400 : 200).send(
      page(err ? `<h1>Erro</h1>${alertBox("error", err)}` : `<h1>Compra recusada</h1><p class="sub">Nada será cobrado.</p>`, opts)
    );
  });


  /* --------------------------- approve: passkey --------------------------- */

  /** Look up a pending approval for a passkey ceremony, or answer with an error. */
  function pendingFor(req: Request, res: Response): Approval | undefined {
    if (!passkeys?.required) {
      jsonError(res, 400, "Nenhuma passkey cadastrada.");
      return undefined;
    }
    const id = String(req.params.id);
    const a = ID_RE.test(id) ? guard.get(id) : undefined;
    if (!a) {
      jsonError(res, 404, "Aprovação não encontrada.");
      return undefined;
    }
    if (a.status !== "pending") {
      jsonError(res, 409, `Esta aprovação não está mais pendente (${STATUS_TEXT[a.status]}).`);
      return undefined;
    }
    return a;
  }

  router.post("/checkout/approve/:id/passkey/options", rateLimits.passkey, noStore, json, async (req, res) => {
    const a = pendingFor(req, res);
    if (!a) return;
    try {
      res.json(await passkeys!.approvalOptions(a.id));
    } catch (e) {
      jsonError(res, 400, (e as Error).message);
    }
  });

  router.post("/checkout/approve/:id/passkey/verify", rateLimits.passkey, noStore, json, async (req, res) => {
    const a = pendingFor(req, res);
    if (!a) return;
    const err = await passkeys!.verifyApproval(a.id, req.body?.response);
    if (err) {
      console.error(`[audit] approval_passkey_failed id=${a.id}`);
      jsonError(res, 400, err);
      return;
    }
    const gErr = guard.approveVerified(a.id, "passkey");
    if (gErr) {
      jsonError(res, 409, gErr);
      return;
    }
    res.json({ ok: true });
  });

  /* ------------------------------ passkeys ------------------------------ */

  function unavailable(res: Response) {
    res
      .status(404)
      .send(
        page(
          `<h1>Passkeys indisponíveis</h1><p class="sub">Configure <code>APPROVAL_PUBLIC_URL</code> com um endereço https (por exemplo, o do Tailscale) e reinicie o servidor.</p>`,
          pkOpts
        )
      );
  }

  router.get("/checkout/passkeys", rateLimits.pages, noStore, (req, res) => {
    if (!passkeys) return unavailable(res);
    if (!guard.enabled) {
      res.send(page(`<h1>Checkout desativado</h1><p class="sub">Configure o PIN com <code>npm run pin:set</code> primeiro.</p>`, pkOpts));
      return;
    }
    const list = passkeys.list();
    const items = list.length
      ? `<ul class="pk-list">${list
          .map(
            (p) =>
              `<li><b>${escapeHtml(p.label)}</b><br/>cadastrada em ${escapeHtml(p.createdAt.slice(0, 10))}${
                p.lastUsedAt ? ` · último uso ${escapeHtml(p.lastUsedAt.slice(0, 10))}` : ""
              }</li>`
          )
          .join("")}</ul>`
      : "";
    const ok = req.query.ok === "1" ? alertBox("success", "Passkey cadastrada. A partir de agora, compras só são aprovadas com ela.") : "";
    const action = list.length
      ? `<p class="sub">Para cadastrar outro aparelho, confirme primeiro com Face ID de um aparelho já cadastrado (o PIN não serve mais para isso).</p>
         ${passkeyButton(`data-mode="unlock"`, "Adicionar este aparelho")}`
      : `<p class="sub">Cadastre o Face ID deste aparelho. Depois do cadastro, <strong>o PIN deixa de aprovar compras</strong>: só a passkey aprova. Para confirmar que é você, digite o PIN uma última vez.</p>
         <form method="post" action="/checkout/passkeys/pin" novalidate>
           <div class="field">
             <label class="field-label" for="pin">PIN de aprovação</label>
             <input class="field-input code" id="pin" name="pin" type="password" required autocomplete="off" inputmode="numeric"/>
           </div>
           <button class="btn" type="submit"><span class="spinner"></span><span>Continuar</span></button>
         </form>`;
    res.send(
      page(
        `<h1>Face ID para aprovar compras</h1>
         ${ok}
         ${list.length ? `<p class="sub">${list.length} passkey(s) cadastrada(s):</p>${items}` : ""}
         ${action}`,
        pkOpts
      )
    );
  });

  router.post("/checkout/passkeys/pin", rateLimits.approvalPost, noStore, form, (req, res) => {
    if (!passkeys) return unavailable(res);
    if (passkeys.required) {
      res.status(403).send(page(`<h1>Não permitido</h1>${alertBox("error", "Já existe passkey cadastrada: confirme com ela para adicionar outra.")}`, pkOpts));
      return;
    }
    const pin = typeof req.body?.pin === "string" ? req.body.pin : "";
    const err = guard.checkOwnerPin(pin);
    if (err) {
      res
        .status(400)
        .send(page(`<h1>Não autorizado</h1>${alertBox("error", err)}<a class="footer-link" href="/checkout/passkeys">tentar novamente</a>`, pkOpts));
      return;
    }
    const ticket = passkeys.ticketFromPin();
    console.error("[audit] passkey_enroll_unlocked method=pin");
    res.send(
      page(
        `<h1>Cadastrar Face ID</h1>
         <p class="sub">Toque no botão e confirme com Face ID. O iPhone guarda a passkey nas Senhas (Chaves do iCloud). Esta autorização vale 5 minutos.</p>
         ${passkeyButton(`data-mode="register" data-ticket="${escapeHtml(ticket)}"`, "Cadastrar Face ID")}`,
        pkOpts
      )
    );
  });

  router.post("/checkout/passkeys/unlock/options", rateLimits.passkey, noStore, json, async (_req, res) => {
    if (!passkeys?.required) return jsonError(res, 400, "Nenhuma passkey cadastrada.");
    try {
      res.json(await passkeys.unlockOptions());
    } catch (e) {
      jsonError(res, 400, (e as Error).message);
    }
  });

  router.post("/checkout/passkeys/unlock/verify", rateLimits.passkey, noStore, json, async (req, res) => {
    if (!passkeys?.required) return jsonError(res, 400, "Nenhuma passkey cadastrada.");
    const r = await passkeys.ticketFromPasskey(req.body?.response);
    if (r.error) return jsonError(res, 400, r.error);
    console.error("[audit] passkey_enroll_unlocked method=passkey");
    res.json({ ticket: r.ticket });
  });

  router.post("/checkout/passkeys/register/options", rateLimits.passkey, noStore, json, async (req, res) => {
    if (!passkeys) return jsonError(res, 404, "Passkeys indisponíveis.");
    try {
      res.json(await passkeys.registrationOptions(req.body?.ticket));
    } catch (e) {
      jsonError(res, 400, (e as Error).message);
    }
  });

  router.post("/checkout/passkeys/register/verify", rateLimits.passkey, noStore, json, async (req, res) => {
    if (!passkeys) return jsonError(res, 404, "Passkeys indisponíveis.");
    const err = await passkeys.register(req.body?.ticket, req.body?.response, deviceLabel(req.header("user-agent")));
    if (err) return jsonError(res, 400, err);
    res.json({ ok: true });
  });

  return router;
}
