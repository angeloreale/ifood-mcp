/**
 * Approve purchases from Telegram, with a bot that belongs to this server only.
 *
 * When the AI asks for an approval, this bot sends the owner a summary built by
 * the server from iFood's own cart, with [Aprovar] [Recusar] buttons. Approving
 * takes two taps (Aprovar → Sim, aprovar). Only callbacks from the allowlisted
 * Telegram user ids count; the AI's own bot can never press these buttons.
 *
 * It uses long polling (getUpdates): nothing is exposed to the internet.
 * It must be a bot of its own — Telegram lets only one program read a bot's
 * updates, and your chat bot (Hermes etc.) is already reading its own.
 *
 * Environment:
 *   TELEGRAM_APPROVAL_BOT_TOKEN   token from @BotFather for a NEW bot
 *   TELEGRAM_APPROVAL_USER_IDS    comma-separated Telegram user ids allowed to approve
 *                                 (leave empty, message the bot, and it tells you your id)
 *   TELEGRAM_APPROVAL_MODE        buttons (default): tapping approves
 *                                 notify: the message only links to the Face ID page
 *                                 (and can reject) — use it if you want passkey-only
 */

import { escapeHtml } from "../http/ui.js";
import { formatBRL, type Approval, type ApprovalEvent, type CheckoutGuard } from "./guard.js";

export type TelegramMode = "buttons" | "notify";

export type TelegramConfig = {
  token: string;
  allowedUserIds: ReadonlySet<number>;
  mode: TelegramMode;
  /** Link to the web approval page (Face ID), when it is reachable from a phone. */
  approvalUrl?: (id: string) => string;
  /** For tests. */
  apiBase?: string;
  pollTimeoutSec?: number;
};

type TgUser = { id: number; is_bot?: boolean; first_name?: string };
type TgChat = { id: number; type: string };
type TgMessage = { message_id: number; chat: TgChat; from?: TgUser; text?: string };
type TgCallback = { id: string; from: TgUser; message?: TgMessage; data?: string };
type TgUpdate = { update_id: number; message?: TgMessage; callback_query?: TgCallback };
type Button = { text: string; callback_data: string };

const TOKEN_RE = /^\d{5,}:[A-Za-z0-9_-]{30,}$/;
const ID_RE = /^[a-f0-9]{32}$/;

class TelegramApiError extends Error {
  constructor(
    readonly code: number,
    message: string
  ) {
    super(message);
  }
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export function telegramConfigFromEnv(env: NodeJS.ProcessEnv = process.env): Omit<TelegramConfig, "approvalUrl"> | undefined {
  const token = env.TELEGRAM_APPROVAL_BOT_TOKEN?.trim();
  if (!token) return undefined;
  if (!TOKEN_RE.test(token)) throw new Error("TELEGRAM_APPROVAL_BOT_TOKEN does not look like a bot token from @BotFather.");
  const ids = (env.TELEGRAM_APPROVAL_USER_IDS ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
    .map((s) => {
      if (!/^\d{1,15}$/.test(s)) throw new Error(`TELEGRAM_APPROVAL_USER_IDS: "${s}" is not a Telegram user id.`);
      return Number(s);
    });
  const mode = (env.TELEGRAM_APPROVAL_MODE?.trim() || "buttons") as TelegramMode;
  if (mode !== "buttons" && mode !== "notify") throw new Error('TELEGRAM_APPROVAL_MODE must be "buttons" or "notify".');
  return { token, allowedUserIds: new Set(ids), mode };
}

export class TelegramApprover {
  private offset = 0;
  private running = false;
  private abort?: AbortController;
  /** approval id → messages we sent about it (to update them later). */
  private sent = new Map<string, { chatId: number; messageId: number }[]>();
  private readonly api: string;

  constructor(
    private readonly guard: CheckoutGuard,
    private readonly cfg: TelegramConfig
  ) {
    this.api = `${cfg.apiBase ?? "https://api.telegram.org"}/bot${cfg.token}`;
    guard.onEvent((e) => void this.onEvent(e));
    guard.approvalHints.push(
      cfg.mode === "buttons"
        ? "O usuário também recebe esta aprovação no Telegram, pelo bot de aprovação, com os botões Aprovar/Recusar. Diga que ele pode aprovar por lá."
        : "O usuário também recebe um aviso desta aprovação no Telegram, pelo bot de aprovação."
    );
  }

  get configured(): boolean {
    return this.cfg.allowedUserIds.size > 0;
  }

  describe(): string {
    return `Telegram ${this.cfg.mode === "buttons" ? "buttons" : "notify-only"} (${
      this.configured ? `${this.cfg.allowedUserIds.size} user(s)` : "NO USER YET — message the bot to get your id"
    })`;
  }

  /* ------------------------------- Bot API ------------------------------- */

  private scrub(s: string): string {
    return s.split(this.cfg.token).join("<token>");
  }

  private async call<T>(method: string, body: Record<string, unknown>, timeoutMs = 15_000): Promise<T> {
    const signal = this.abort ? AbortSignal.any([this.abort.signal, AbortSignal.timeout(timeoutMs)]) : AbortSignal.timeout(timeoutMs);
    const res = await fetch(`${this.api}/${method}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
      signal,
    });
    const j = (await res.json().catch(() => ({ ok: false, error_code: res.status, description: "invalid JSON" }))) as {
      ok: boolean;
      result?: T;
      error_code?: number;
      description?: string;
    };
    if (!j.ok) throw new TelegramApiError(j.error_code ?? res.status, this.scrub(j.description ?? "error"));
    return j.result as T;
  }

  private async send(chatId: number, text: string, buttons?: Button[][]): Promise<TgMessage | undefined> {
    try {
      return await this.call<TgMessage>("sendMessage", {
        chat_id: chatId,
        text,
        parse_mode: "HTML",
        link_preview_options: { is_disabled: true },
        ...(buttons ? { reply_markup: { inline_keyboard: buttons } } : {}),
      });
    } catch (e) {
      console.error(`[telegram] sendMessage failed: ${this.scrub((e as Error).message)}`);
      return undefined;
    }
  }

  private async edit(chatId: number, messageId: number, text: string, buttons?: Button[][]): Promise<void> {
    try {
      await this.call("editMessageText", {
        chat_id: chatId,
        message_id: messageId,
        text,
        parse_mode: "HTML",
        link_preview_options: { is_disabled: true },
        reply_markup: { inline_keyboard: buttons ?? [] },
      });
    } catch (e) {
      if (!/not modified/i.test((e as Error).message)) {
        console.error(`[telegram] editMessageText failed: ${this.scrub((e as Error).message)}`);
      }
    }
  }

  private async answer(id: string, text?: string): Promise<void> {
    try {
      await this.call("answerCallbackQuery", { callback_query_id: id, ...(text ? { text, show_alert: false } : {}) });
    } catch {
      // callback may be too old; harmless
    }
  }

  /* ------------------------------ rendering ------------------------------ */

  private money(a: Approval, raw: number | undefined): string {
    if (raw === undefined) return "";
    return formatBRL(a.summary.amountUnit === "centavos" ? raw / 100 : raw);
  }

  private render(a: Approval, footer: string): string {
    const s = a.summary;
    const lines: string[] = ["🛒 <b>Aprovar compra no iFood?</b>", ""];
    if (s.merchantName || s.merchantId) lines.push(`<b>Loja:</b> ${escapeHtml(s.merchantName ?? s.merchantId ?? "")}`);
    if (s.address) lines.push(`<b>Entrega em:</b> ${escapeHtml(s.address)}`);
    if (s.deliveryMethod) lines.push(`<b>Entrega:</b> ${escapeHtml(s.deliveryMethod)}`);
    if (s.payment?.length) lines.push(`<b>Pagamento:</b> ${s.payment.map(escapeHtml).join("; ")}`);
    lines.push("");
    const items = s.items.slice(0, 30).map((i) => {
      const price = this.money(a, i.totalPrice ?? (i.unitPrice !== undefined ? i.unitPrice * i.quantity : undefined));
      const det = i.details?.length ? ` <i>(${i.details.slice(0, 4).map(escapeHtml).join(", ")})</i>` : "";
      return `${i.quantity}× ${escapeHtml(i.name ?? i.ids[0] ?? "item")}${det}${price ? ` — ${escapeHtml(price)}` : ""}`;
    });
    if (s.items.length > 30) items.push(`… e mais ${s.items.length - 30} itens`);
    lines.push(...items);
    if (s.itemsSource === "bot-declared") lines.push("<i>(itens declarados pelo bot; o total foi conferido no carrinho do iFood)</i>");
    lines.push("", `<b>Total: ${escapeHtml(formatBRL(s.expectedTotal))}</b>`);
    for (const w of s.warnings.slice(0, 5)) lines.push(`⚠️ ${escapeHtml(w)}`);
    lines.push("", footer);
    const text = lines.join("\n");
    return text.length > 4000 ? `${text.slice(0, 3990)}\n…` : text;
  }

  private pendingFooter(a: Approval): string {
    const mins = Math.max(0, Math.round((a.expiresAt - Date.now() / 1000) / 60));
    const link = this.cfg.approvalUrl ? this.cfg.approvalUrl(a.id) : undefined;
    const parts = [`⏳ Expira em ~${mins} min.`];
    if (link) parts.push(`${this.cfg.mode === "buttons" ? "Ou aprove" : "Aprove"} com Face ID: ${escapeHtml(link)}`);
    return parts.join("\n");
  }

  private buttons(a: Approval): Button[][] {
    const total = formatBRL(a.summary.expectedTotal);
    const reject = { text: "❌ Recusar", callback_data: `no:${a.id}` };
    return this.cfg.mode === "buttons" ? [[{ text: `✅ Aprovar ${total}`, callback_data: `ok:${a.id}` }], [reject]] : [[reject]];
  }

  private statusLine(a: Approval): string {
    switch (a.status) {
      case "approved":
        return `✅ <b>Aprovada</b>${a.decidedBy === "passkey" ? " com Face ID" : a.decidedBy === "telegram" ? " pelo Telegram" : a.decidedBy === "pin" ? " com PIN" : ""}. O bot já pode finalizar o pedido.`;
      case "rejected":
        return `❌ <b>Recusada</b>${a.reason ? ` (${escapeHtml(a.reason)})` : ""}. Nada será cobrado.`;
      case "invalidated":
        return `⚠️ <b>Cancelada:</b> ${escapeHtml(a.reason ?? "o carrinho mudou")}. Peça ao bot uma nova aprovação.`;
      case "expired":
        return "⌛ <b>Expirada.</b> Peça ao bot uma nova aprovação.";
      default:
        return `Status: ${escapeHtml(a.status)}`;
    }
  }

  /* -------------------------------- events -------------------------------- */

  private async onEvent(e: ApprovalEvent): Promise<void> {
    const a = e.approval;
    if (e.type === "requested") {
      if (!this.configured) {
        console.error("[telegram] approval not sent: TELEGRAM_APPROVAL_USER_IDS is empty");
        return;
      }
      const msgs: { chatId: number; messageId: number }[] = [];
      for (const uid of this.cfg.allowedUserIds) {
        const m = await this.send(uid, this.render(a, this.pendingFooter(a)), this.buttons(a));
        if (m) msgs.push({ chatId: uid, messageId: m.message_id });
      }
      this.sent.set(a.id, msgs);
      this.prune();
      return;
    }
    // decided elsewhere (or here): show the final state and drop the buttons
    for (const m of this.sent.get(a.id) ?? []) await this.edit(m.chatId, m.messageId, this.render(a, this.statusLine(a)));
  }

  private prune(): void {
    while (this.sent.size > 200) this.sent.delete(this.sent.keys().next().value as string);
  }

  /* -------------------------------- polling -------------------------------- */

  start(): void {
    if (this.running) return;
    this.running = true;
    this.abort = new AbortController();
    void this.loop();
  }

  stop(): void {
    this.running = false;
    this.abort?.abort();
  }

  private async loop(): Promise<void> {
    const timeout = this.cfg.pollTimeoutSec ?? 50;
    let backoff = 1000;
    try {
      const me = await this.call<TgUser & { username?: string }>("getMe", {});
      console.error(`[telegram] approval bot @${me.username ?? me.id} ready — ${this.describe()}`);
    } catch (e) {
      console.error(`[telegram] getMe failed: ${this.scrub((e as Error).message)}`);
    }
    while (this.running) {
      try {
        const updates = await this.call<TgUpdate[]>(
          "getUpdates",
          { offset: this.offset, timeout, allowed_updates: ["message", "callback_query"] },
          (timeout + 15) * 1000
        );
        backoff = 1000;
        for (const u of updates) {
          this.offset = Math.max(this.offset, u.update_id + 1);
          try {
            if (u.callback_query) await this.onCallback(u.callback_query);
            else if (u.message) await this.onMessage(u.message);
          } catch (e) {
            console.error(`[telegram] update failed: ${this.scrub((e as Error).message)}`);
          }
        }
      } catch (e) {
        if (!this.running) break;
        const err = e as Error;
        if (err instanceof TelegramApiError && err.code === 409) {
          console.error(
            "[telegram] another program is reading this bot's updates (or a webhook is set). Use a bot ONLY for approvals, not the one your chat bot uses."
          );
          backoff = 30_000;
        } else if (err instanceof TelegramApiError && err.code === 401) {
          console.error("[telegram] TELEGRAM_APPROVAL_BOT_TOKEN was refused by Telegram (revoked?). Stopping.");
          this.running = false;
          break;
        } else {
          console.error(`[telegram] polling error: ${this.scrub(err.message)}`);
        }
        await sleep(backoff);
        backoff = Math.min(backoff * 2, 60_000);
      }
    }
  }

  private allowed(user: TgUser | undefined, chat: TgChat | undefined): boolean {
    return (
      !!user &&
      !user.is_bot &&
      this.cfg.allowedUserIds.has(user.id) &&
      !!chat &&
      chat.type === "private" &&
      chat.id === user.id
    );
  }

  private async onMessage(m: TgMessage): Promise<void> {
    if (m.chat.type !== "private" || !m.from || m.from.is_bot) return;
    if (!this.configured) {
      console.error(`[telegram] setup: message from user id ${m.from.id}`);
      await this.send(
        m.chat.id,
        `Seu ID do Telegram é <code>${m.from.id}</code>.\n\nColoque <code>TELEGRAM_APPROVAL_USER_IDS=${m.from.id}</code> no .env do servidor iFood MCP e reinicie. Depois disso, só você poderá aprovar compras aqui.`
      );
      return;
    }
    if (!this.allowed(m.from, m.chat)) {
      console.error(`[telegram] ignored message from unknown user id ${m.from.id}`);
      return;
    }
    await this.send(
      m.chat.id,
      "✅ Tudo certo. Os pedidos que o seu bot preparar chegam aqui para você aprovar.\n\nEu só cuido das aprovações: para pedir comida, fale com o seu bot de sempre."
    );
  }

  private async onCallback(cq: TgCallback): Promise<void> {
    const msg = cq.message;
    if (!this.allowed(cq.from, msg?.chat)) {
      console.error(`[audit] telegram_callback_refused user=${cq.from?.id}`);
      await this.answer(cq.id, "Não autorizado.");
      return;
    }
    const m = /^(ok|yes|back|no):([a-f0-9]{32})$/.exec(cq.data ?? "");
    if (!m || !ID_RE.test(m[2]) || !msg) {
      await this.answer(cq.id);
      return;
    }
    const [, action, id] = m;
    const a = this.guard.get(id);
    if (!a) {
      await this.answer(cq.id, "Aprovação não encontrada (o servidor pode ter reiniciado).");
      await this.edit(msg.chat.id, msg.message_id, "⌛ Esta aprovação não existe mais. Peça ao bot uma nova.");
      return;
    }
    if (!this.sent.has(id)) this.sent.set(id, [{ chatId: msg.chat.id, messageId: msg.message_id }]);

    if (a.status !== "pending") {
      await this.answer(cq.id, "Esta aprovação não está mais pendente.");
      await this.edit(msg.chat.id, msg.message_id, this.render(a, this.statusLine(a)));
      return;
    }

    const total = formatBRL(a.summary.expectedTotal);
    switch (action) {
      case "ok": {
        if (this.cfg.mode !== "buttons") return this.answer(cq.id, "Aprove pelo link com Face ID.");
        await this.answer(cq.id);
        await this.edit(msg.chat.id, msg.message_id, this.render(a, `Confirma a compra de <b>${escapeHtml(total)}</b>?`), [
          [{ text: `✔️ Sim, aprovar ${total}`, callback_data: `yes:${id}` }],
          [{ text: "↩️ Voltar", callback_data: `back:${id}` }],
        ]);
        return;
      }
      case "back":
        await this.answer(cq.id);
        await this.edit(msg.chat.id, msg.message_id, this.render(a, this.pendingFooter(a)), this.buttons(a));
        return;
      case "yes": {
        if (this.cfg.mode !== "buttons") return this.answer(cq.id, "Aprove pelo link com Face ID.");
        const err = this.guard.approveVerified(id, "telegram");
        console.error(`[audit] telegram_approve id=${id} user=${cq.from.id} ok=${!err}`);
        await this.answer(cq.id, err ?? "Compra aprovada.");
        if (err) await this.edit(msg.chat.id, msg.message_id, this.render(a, `⚠️ ${escapeHtml(err)}`));
        return; // success: the "decided" event edits the message
      }
      case "no": {
        const err = this.guard.reject(id, "telegram");
        await this.answer(cq.id, err ?? "Compra recusada.");
        return;
      }
    }
  }
}
