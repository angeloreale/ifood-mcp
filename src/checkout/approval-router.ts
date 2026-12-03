/**
 * /checkout/approve/:id — the human-only approval page.
 *
 * Everything shown here is computed by the server from iFood's own cart
 * response (not from text the bot wrote), and approving requires
 * CHECKOUT_APPROVAL_PIN, which the bot never has.
 */

import express, { Router } from "express";

import { alertBox, escapeHtml, page } from "../http/ui.js";
import { noStore, rateLimits } from "../http/security.js";
import { formatBRL, type Approval, type CheckoutGuard } from "./guard.js";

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

const opts = { title: "iFood MCP · Aprovar compra", scope: "MCP · Aprovação de compra", footer: "A compra só é feita depois que você aprovar com seu PIN" };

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

export function createApprovalRouter(guard: CheckoutGuard): Router {
  const router = Router();
  const form = express.urlencoded({ extended: false, limit: "4kb" });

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
           ${renderSummary(a)}`,
          opts
        )
      );
      return;
    }
    const mins = Math.max(0, Math.round((a.expiresAt - Date.now() / 1000) / 60));
    res.send(
      page(
        `<h1>Autorizar compra</h1>
         <p class="sub">Seu bot preparou este pedido. Confira os itens e o valor. Nada é cobrado sem a sua aprovação. Este link expira em ~${mins} min.</p>
         ${renderSummary(a)}
         <form method="post" action="/checkout/approve/${escapeHtml(a.id)}" novalidate>
           <div class="field">
             <label class="field-label" for="pin">PIN de aprovação</label>
             <input class="field-input code" id="pin" name="pin" type="password" required autocomplete="off" inputmode="numeric"/>
             <p class="field-hint">O PIN definido em CHECKOUT_APPROVAL_PIN. Nunca passe esse PIN para o bot.</p>
           </div>
           <button class="btn" type="submit"><span class="spinner"></span><span>Aprovar compra de ${escapeHtml(
             formatBRL(a.summary.expectedTotal)
           )}</span></button>
         </form>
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

  return router;
}
