/**
 * CheckoutGuard — human-in-the-loop approval for placing iFood orders.
 *
 * The bot can build a cart and prepare a checkout, but it can never pay on its
 * own. The flow is:
 *
 *   1. ifood_cart_create / set_delivery_method / set_payment_method
 *        → every iFood cart response is recorded here (the server's own copy,
 *          which the bot can't tamper with).
 *   2. ifood_checkout_request_approval { cartId, checkoutPayload,
 *                                        expectedItems, expectedTotal }
 *        → the server checks that
 *            - the items the bot declares are exactly the items it put in the cart,
 *            - the cart iFood returned contains those items and nothing else,
 *            - the cart total and the payment amount equal expectedTotal,
 *            - the total is under CHECKOUT_MAX_TOTAL_BRL (if set),
 *          then freezes the payload and returns an approval link.
 *   3. The human opens the link, reviews the server-rendered summary and
 *      approves it with a passkey (Face ID / Touch ID) or, until the first
 *      passkey is registered, with the approval PIN. The bot never sees either.
 *      Once a passkey exists, PIN approval is refused.
 *   4. ifood_checkout { approvalId }
 *        → sends exactly the frozen payload, once. Any cart change after the
 *          approval request invalidates it.
 */

import { randomBytes } from "crypto";

import { pinVerifierFromEnv, verifierFromPlain, type PinVerifier } from "./pin.js";

/* --------------------------------- types --------------------------------- */

export type RequestedItem = { id: string; quantity: number; name?: string };

export type ExtractedItem = {
  ids: string[];
  name?: string;
  quantity: number;
  unitPrice?: number;
  totalPrice?: number;
  details?: string[];
};

export type ApprovalSummary = {
  merchantName?: string;
  merchantId?: string;
  deliveryMethod?: string;
  address?: string;
  payment?: string[];
  items: ExtractedItem[];
  itemsSource: "ifood-cart" | "bot-declared";
  expectedTotal: number;
  amountUnit: "reais" | "centavos";
  totalsFound: { path: string; raw: number }[];
  paymentAmount?: number;
  warnings: string[];
  cartJson: string;
  /** Everything in the payload except cartRequest (payment sources, signature). */
  paymentJson: string;
};

export type ApprovalStatus =
  | "pending"
  | "approved"
  | "rejected"
  | "expired"
  | "invalidated"
  | "used"
  | "succeeded"
  | "failed";

export type Approval = {
  id: string;
  userKey: string;
  cartId: string;
  cartVersion: number;
  payload: Record<string, unknown>;
  summary: ApprovalSummary;
  status: ApprovalStatus;
  reason?: string;
  createdAt: number;
  expiresAt: number;
  decidedAt?: number;
  pinFailures: number;
  result?: string;
  /** How it was decided: pin, passkey, telegram, web-reject, telegram-reject… */
  decidedBy?: string;
};

export type ApprovalMethod = "pin" | "passkey" | "telegram";

/** Emitted so other approval channels (Telegram) can follow what happens. */
export type ApprovalEvent = { type: "requested" | "decided"; approval: Approval };

type CartRecord = {
  cartId: string;
  userKey: string;
  merchant?: { id?: string; name?: string };
  address?: Record<string, unknown>;
  delivery?: Record<string, unknown>;
  requestedItems: RequestedItem[];
  /** iFood responses for this cart, oldest first (capped). */
  snapshots: unknown[];
  version: number;
  updatedAt: number;
};

export type GuardConfig = {
  /** Base URL used to build approval links, e.g. https://mcp.example.com */
  approvalBaseUrl: string;
  /** Human approval PIN (plain; tests and legacy config). */
  pin?: string;
  /** Human approval PIN verifier (from CHECKOUT_APPROVAL_PIN_HASH). Takes precedence over pin. */
  pinVerifier?: PinVerifier;
  /** Optional hard ceiling for a single order, in BRL. */
  maxTotalBRL?: number;
  pendingTtlSec?: number;
  approvedTtlSec?: number;
};

export class GuardError extends Error {}

/** The only top-level fields a checkout payload may carry. Anything else (tips, coupons…) is refused. */
export const ALLOWED_PAYLOAD_KEYS = ["paymentSources", "signature", "cartRequest"];

/* ------------------------------ small helpers ----------------------------- */

const now = () => Math.floor(Date.now() / 1000);

/** Deterministic JSON (sorted keys) for equality checks. */
export function canonicalJson(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(",")}]`;
  if (v && typeof v === "object") {
    const keys = Object.keys(v as Record<string, unknown>).sort();
    return `{${keys
      .filter((k) => (v as Record<string, unknown>)[k] !== undefined)
      .map((k) => `${JSON.stringify(k)}:${canonicalJson((v as Record<string, unknown>)[k])}`)
      .join(",")}}`;
  }
  return JSON.stringify(v ?? null);
}

function isObj(v: unknown): v is Record<string, unknown> {
  return !!v && typeof v === "object" && !Array.isArray(v);
}

/** Number from 12.9 | "12.90" | { value: 12.9 } | { amount: 12.9 }. */
export function num(v: unknown): number | undefined {
  if (typeof v === "number" && Number.isFinite(v)) return v;
  if (typeof v === "string" && /^-?\d+(\.\d+)?$/.test(v.trim())) return Number(v);
  if (isObj(v)) {
    for (const k of ["value", "amount", "total"]) {
      if (typeof v[k] === "number" && Number.isFinite(v[k] as number)) return v[k] as number;
    }
  }
  return undefined;
}

function str(v: unknown): string | undefined {
  return typeof v === "string" && v.trim() ? v.trim() : undefined;
}

export function formatBRL(v: number): string {
  return v.toLocaleString("pt-BR", { style: "currency", currency: "BRL" });
}

/** Does `raw` equal `expectedBRL`, either in reais or in centavos? */
export function amountMatches(raw: number, expectedBRL: number): "reais" | "centavos" | null {
  if (Math.abs(raw - expectedBRL) < 0.005) return "reais";
  if (Number.isInteger(raw) && raw === Math.round(expectedBRL * 100)) return "centavos";
  return null;
}

/* ------------------------------ cart parsing ------------------------------ */

const ITEM_ARRAY_KEYS = ["items", "bagItems", "orderItems", "cartItems", "products"];
const ITEM_ID_KEYS = ["id", "itemId", "catalogItemId", "productId", "code", "uuid", "externalCode"];
const ITEM_NAME_KEYS = ["name", "description", "title", "itemName"];
const ITEM_QTY_KEYS = ["quantity", "qty"];
const ITEM_UNIT_KEYS = ["unitPrice", "unitValue", "price", "unitaryPrice"];
const ITEM_TOTAL_KEYS = ["totalPrice", "totalValue", "total", "amount"];
const SUBITEM_KEYS = ["subItems", "garnishItems", "options", "choices", "complements"];
const TOTAL_KEYS = new Set([
  "total",
  "totalValue",
  "totalAmount",
  "totalPrice",
  "totalOrder",
  "orderTotal",
  "grandTotal",
  "finalTotal",
  "finalValue",
  "totalWithFees",
  "amountToPay",
]);

function looksLikeItemArray(v: unknown): v is Record<string, unknown>[] {
  return (
    Array.isArray(v) &&
    v.length > 0 &&
    v.every((e) => isObj(e) && ITEM_QTY_KEYS.some((k) => num(e[k]) !== undefined))
  );
}

/** Find the item list inside an iFood cart response (BFS, objects only). */
export function findItemArray(root: unknown, maxDepth = 5): Record<string, unknown>[] | undefined {
  let level: unknown[] = [root];
  for (let d = 0; d <= maxDepth && level.length; d++) {
    const next: unknown[] = [];
    for (const node of level) {
      if (!isObj(node)) continue;
      for (const k of ITEM_ARRAY_KEYS) {
        if (looksLikeItemArray(node[k])) return node[k] as Record<string, unknown>[];
      }
      for (const v of Object.values(node)) if (isObj(v)) next.push(v);
    }
    level = next;
  }
  return undefined;
}

function pick<T>(o: Record<string, unknown>, keys: string[], f: (v: unknown) => T | undefined): T | undefined {
  for (const k of keys) {
    const r = f(o[k]);
    if (r !== undefined) return r;
  }
  return undefined;
}

export function extractItems(root: unknown): ExtractedItem[] | undefined {
  const arr = findItemArray(root);
  if (!arr) return undefined;
  return arr.map((e) => {
    const ids = ITEM_ID_KEYS.map((k) => e[k]).filter((v): v is string => typeof v === "string" && !!v);
    const subs = pick(e, SUBITEM_KEYS, (v) => (Array.isArray(v) ? v : undefined)) ?? [];
    const details = subs
      .filter(isObj)
      .map((s) => {
        const n = pick(s, ITEM_NAME_KEYS, str);
        const q = pick(s, ITEM_QTY_KEYS, num);
        return n ? (q && q !== 1 ? `${q}× ${n}` : n) : undefined;
      })
      .filter((s): s is string => !!s);
    return {
      ids,
      name: pick(e, ITEM_NAME_KEYS, str),
      quantity: pick(e, ITEM_QTY_KEYS, num) ?? 0,
      unitPrice: pick(e, ITEM_UNIT_KEYS, num),
      totalPrice: pick(e, ITEM_TOTAL_KEYS, num),
      details: details.length ? details : undefined,
    };
  });
}

/** Numeric total-like fields, walking objects only (never into item arrays). */
export function findTotals(root: unknown, maxDepth = 4): { path: string; raw: number }[] {
  const out: { path: string; raw: number }[] = [];
  const walk = (node: unknown, path: string, depth: number) => {
    if (!isObj(node) || depth > maxDepth) return;
    for (const [k, v] of Object.entries(node)) {
      const p = path ? `${path}.${k}` : k;
      if (TOTAL_KEYS.has(k)) {
        const n = num(v);
        if (n !== undefined) out.push({ path: p, raw: n });
      }
      if (isObj(v)) walk(v, p, depth + 1);
    }
  };
  walk(root, "", 0);
  return out;
}

/** Sum of paymentSources.sources[].amount in a checkout payload, if present. */
export function paymentAmount(payload: Record<string, unknown>): number | undefined {
  const ps = payload.paymentSources;
  const sources = isObj(ps) ? ps.sources : undefined;
  if (!Array.isArray(sources) || !sources.length) return undefined;
  let sum = 0;
  let found = false;
  for (const s of sources) {
    if (!isObj(s)) continue;
    const n = pick(s, ["amount", "value", "total"], num);
    if (n !== undefined) {
      sum += n;
      found = true;
    }
  }
  return found ? Math.round(sum * 100) / 100 : undefined;
}

function describePayment(payload: Record<string, unknown>): string[] | undefined {
  const ps = payload.paymentSources;
  const sources = isObj(ps) ? ps.sources : undefined;
  if (!Array.isArray(sources)) return undefined;
  const out = sources.filter(isObj).map((s) => {
    const parts = [
      str(s.type) ?? str(s.method) ?? str(s.paymentType),
      str(s.brand) ?? (isObj(s.brand) ? str(s.brand.name) : undefined),
      str(s.name) ?? str(s.description),
      str(s.lastFourDigits) ?? str(s.last4) ? `final ${str(s.lastFourDigits) ?? str(s.last4)}` : undefined,
    ].filter(Boolean);
    return parts.join(" · ") || "forma de pagamento informada";
  });
  return out.length ? out : undefined;
}

function describeAddress(a: unknown): string | undefined {
  if (!isObj(a)) return undefined;
  const line = [
    [str(a.streetName), str(a.streetNumber)].filter(Boolean).join(", "),
    str(a.complement),
    str(a.neighborhood) ?? str(a.district),
    [str(a.city), str(a.state)].filter(Boolean).join("/"),
  ].filter((s) => s && s.length);
  return line.length ? line.join(" — ") : undefined;
}

/**
 * iFood now answers cart calls with { cartResponse: <cart>, signature }. Keep
 * working on the cart itself, as before: its id, items and totals, and the
 * exact object later sent back as checkout's cartRequest.
 */
export function unwrapCart(resp: unknown): unknown {
  return isObj(resp) && isObj(resp.cartResponse) ? resp.cartResponse : resp;
}

function findCartId(resp: unknown): string | undefined {
  if (!isObj(resp)) return undefined;
  for (const k of ["cartId", "id", "uuid"]) if (str(resp[k])) return str(resp[k]);
  for (const k of ["cart", "data"]) {
    const inner = resp[k];
    if (isObj(inner)) for (const kk of ["cartId", "id", "uuid"]) if (str(inner[kk])) return str(inner[kk]);
  }
  return undefined;
}

function normalizeRequested(items: unknown): RequestedItem[] {
  if (!Array.isArray(items)) return [];
  return items
    .filter(isObj)
    .map((i) => ({ id: String(i.id ?? ""), quantity: Number(i.quantity ?? 0), name: str(i.name) }))
    .filter((i) => i.id && Number.isFinite(i.quantity) && i.quantity > 0);
}

function qtyById(items: RequestedItem[]): Map<string, number> {
  const m = new Map<string, number>();
  for (const i of items) m.set(i.id, (m.get(i.id) ?? 0) + i.quantity);
  return m;
}

function sameQuantities(a: Map<string, number>, b: Map<string, number>): boolean {
  if (a.size !== b.size) return false;
  for (const [k, v] of a) if (b.get(k) !== v) return false;
  return true;
}

function describeQty(m: Map<string, number>): string {
  return [...m].map(([id, q]) => `${q}× ${id}`).join(", ") || "(nenhum)";
}

/* --------------------------------- guard --------------------------------- */

const MAX_CARTS_PER_USER = 50;
const MAX_SNAPSHOTS = 10;
const PIN_FAILS_PER_APPROVAL = 5;
const GLOBAL_PIN_FAILS = 10;
const GLOBAL_PIN_WINDOW_SEC = 3600;

export class CheckoutGuard {
  private carts = new Map<string, CartRecord>(); // key: userKey|cartId
  private approvals = new Map<string, Approval>();
  private verifyPin?: PinVerifier;
  private pinFailures: number[] = [];
  private passkeyRequired: () => boolean = () => false;
  private listeners: ((e: ApprovalEvent) => void)[] = [];
  /** Extra instructions for the bot about where the human approves (set by the channels). */
  approvalHints: string[] = [];

  constructor(private readonly cfg: GuardConfig) {
    if (cfg.pinVerifier) this.verifyPin = cfg.pinVerifier;
    else if (cfg.pin !== undefined) this.verifyPin = verifierFromPlain(cfg.pin);
  }

  get enabled(): boolean {
    return !!this.verifyPin;
  }

  onEvent(fn: (e: ApprovalEvent) => void): void {
    this.listeners.push(fn);
  }

  private emit(e: ApprovalEvent): void {
    for (const l of this.listeners) {
      try {
        l(e);
      } catch (err) {
        console.error(`[ifood-mcp] approval listener failed: ${(err as Error).message}`);
      }
    }
  }

  /** When the callback returns true (a passkey is registered), approving with the PIN is refused. */
  setPasskeyPolicy(required: () => boolean): void {
    this.passkeyRequired = required;
  }

  get pinApprovalAllowed(): boolean {
    return this.enabled && !this.passkeyRequired();
  }

  /**
   * Check the owner PIN outside an approval (registering the first passkey).
   * Shares the global lockout with approvals. Returns null when correct.
   */
  checkOwnerPin(pin: string): string | null {
    if (!this.verifyPin) return "Checkout está desativado (PIN não configurado).";
    if (this.pinLocked()) return "Muitas tentativas de PIN erradas. Bloqueado por 1 hora.";
    if (!this.verifyPin(pin)) {
      this.pinFailures.push(now());
      console.error("[audit] owner_pin_failed");
      return "PIN incorreto.";
    }
    return null;
  }

  approvalUrl(id: string): string {
    return `${this.cfg.approvalBaseUrl.replace(/\/$/, "")}/checkout/approve/${id}`;
  }

  /* ------------------------- cart bookkeeping ------------------------- */

  private key(userKey: string, cartId: string) {
    return `${userKey}|${cartId}`;
  }

  recordCartCreate(userKey: string, args: Record<string, unknown>, rawResponse: unknown): string | undefined {
    const response = unwrapCart(rawResponse);
    const cartId = findCartId(response);
    if (!cartId) {
      console.error("[audit] cart_created but no cart id found in iFood response; checkout approval will be unavailable for it");
      return undefined;
    }
    const merchant = isObj(args.merchant)
      ? { id: str(args.merchant.id), name: str(args.merchant.name) }
      : undefined;
    const rec: CartRecord = {
      cartId,
      userKey,
      merchant,
      address: isObj(args.address) ? args.address : undefined,
      delivery: isObj(args.delivery) ? args.delivery : undefined,
      requestedItems: normalizeRequested(args.items),
      snapshots: [response],
      version: 1,
      updatedAt: now(),
    };
    this.carts.set(this.key(userKey, cartId), rec);
    this.trimCarts(userKey);
    console.error(`[audit] cart_created user=${userKey.slice(0, 8)} cart=${cartId} items=${rec.requestedItems.length}`);
    return cartId;
  }

  /** Call BEFORE a cart mutation is attempted: any change voids approvals. */
  cartWillChange(userKey: string, cartId: string): void {
    const rec = this.carts.get(this.key(userKey, cartId));
    if (rec) {
      rec.version++;
      rec.updatedAt = now();
    }
    for (const a of this.approvals.values()) {
      if (a.userKey === userKey && a.cartId === cartId && (a.status === "pending" || a.status === "approved")) {
        a.status = "invalidated";
        a.reason = "o carrinho foi alterado depois do pedido de aprovação";
        console.error(`[audit] approval_invalidated id=${a.id} cart=${cartId}`);
      }
    }
  }

  recordCartUpdate(userKey: string, cartId: string, rawResponse: unknown): void {
    const response = unwrapCart(rawResponse);
    const rec = this.carts.get(this.key(userKey, cartId));
    if (!rec) return;
    if (isObj(response)) {
      rec.snapshots.push(response);
      if (rec.snapshots.length > MAX_SNAPSHOTS) rec.snapshots.shift();
    }
    rec.updatedAt = now();
  }

  private trimCarts(userKey: string) {
    const mine = [...this.carts.values()].filter((c) => c.userKey === userKey);
    if (mine.length <= MAX_CARTS_PER_USER) return;
    mine.sort((a, b) => a.updatedAt - b.updatedAt);
    for (const c of mine.slice(0, mine.length - MAX_CARTS_PER_USER)) this.carts.delete(this.key(userKey, c.cartId));
  }

  /* ------------------------- approval request ------------------------- */

  requestApproval(
    userKey: string,
    input: { cartId: unknown; checkoutPayload: unknown; expectedItems: unknown; expectedTotal: unknown }
  ): Approval {
    if (!this.enabled) {
      throw new GuardError(
        "Checkout está desativado: o dono do servidor precisa configurar o PIN de aprovação (npm run pin:set) para habilitar compras com aprovação humana."
      );
    }
    const cartId = str(input.cartId);
    if (!cartId) throw new GuardError("cartId é obrigatório.");
    if (!isObj(input.checkoutPayload)) throw new GuardError("checkoutPayload deve ser um objeto.");
    const extraKeys = Object.keys(input.checkoutPayload).filter((k) => !ALLOWED_PAYLOAD_KEYS.includes(k));
    if (extraKeys.length) {
      throw new GuardError(
        `checkoutPayload tem campos não permitidos: ${extraKeys.join(", ")}. Permitidos: ${ALLOWED_PAYLOAD_KEYS.join(", ")}.`
      );
    }
    const expectedTotal = num(input.expectedTotal);
    if (expectedTotal === undefined || expectedTotal <= 0) {
      throw new GuardError("expectedTotal (valor total em reais, ex: 45.90) é obrigatório.");
    }
    if (this.cfg.maxTotalBRL !== undefined && expectedTotal > this.cfg.maxTotalBRL) {
      throw new GuardError(
        `Total ${formatBRL(expectedTotal)} excede o limite configurado de ${formatBRL(this.cfg.maxTotalBRL)} (CHECKOUT_MAX_TOTAL_BRL).`
      );
    }

    const rec = this.carts.get(this.key(userKey, cartId));
    if (!rec) {
      throw new GuardError(
        "Carrinho desconhecido. Só é possível pedir aprovação para carrinhos criados com ifood_cart_create nesta sessão do servidor."
      );
    }

    // 1) Bot-declared items must equal the items it actually put in the cart.
    const expectedItems = normalizeRequested(input.expectedItems);
    if (!expectedItems.length) throw new GuardError("expectedItems (lista de {id, quantity}) é obrigatório.");
    const expectedQty = qtyById(expectedItems);
    const requestedQty = qtyById(rec.requestedItems);
    if (!sameQuantities(expectedQty, requestedQty)) {
      throw new GuardError(
        `Itens divergentes. Pedido pelo usuário (expectedItems): ${describeQty(expectedQty)}. No carrinho criado: ${describeQty(requestedQty)}.`
      );
    }

    // 2) Resolve the cart snapshot that will be sent as cartRequest.
    const payload: Record<string, unknown> = structuredClone(input.checkoutPayload);
    let cartObj: unknown;
    if (payload.cartRequest !== undefined) {
      try {
        cartObj = typeof payload.cartRequest === "string" ? JSON.parse(payload.cartRequest) : payload.cartRequest;
      } catch {
        throw new GuardError("checkoutPayload.cartRequest não é um JSON válido.");
      }
      const c = canonicalJson(cartObj);
      if (!rec.snapshots.some((s) => canonicalJson(s) === c)) {
        throw new GuardError(
          "checkoutPayload.cartRequest não corresponde a nenhuma resposta do iFood para este carrinho. Omita cartRequest para o servidor usar a versão mais recente, ou envie a resposta sem modificações."
        );
      }
    } else {
      cartObj = rec.snapshots[rec.snapshots.length - 1];
      payload.cartRequest = JSON.stringify(cartObj);
    }

    const warnings: string[] = [];

    // 3) Items in iFood's cart must be exactly the requested ones.
    const extracted = extractItems(cartObj);
    let items: ExtractedItem[];
    let itemsSource: ApprovalSummary["itemsSource"];
    if (extracted) {
      const requestedIds = new Set(requestedQty.keys());
      const matchedId = (e: ExtractedItem) => e.ids.find((id) => requestedIds.has(id));
      const matches = extracted.map(matchedId);
      if (matches.every(Boolean)) {
        const got = new Map<string, number>();
        extracted.forEach((e, i) => got.set(matches[i]!, (got.get(matches[i]!) ?? 0) + e.quantity));
        if (!sameQuantities(got, requestedQty)) {
          throw new GuardError(
            `O carrinho do iFood não bate com o pedido. iFood: ${describeQty(got)}. Pedido: ${describeQty(requestedQty)}.`
          );
        }
      } else if (matches.some(Boolean)) {
        throw new GuardError("O carrinho do iFood contém itens que não foram pedidos. Recrie o carrinho.");
      } else {
        const gotTotal = extracted.reduce((s, e) => s + e.quantity, 0);
        const wantTotal = [...requestedQty.values()].reduce((s, q) => s + q, 0);
        if (gotTotal !== wantTotal) {
          throw new GuardError(
            `O carrinho do iFood tem ${gotTotal} unidade(s), mas foram pedidas ${wantTotal}. Recrie o carrinho.`
          );
        }
        warnings.push("Os IDs dos itens no carrinho do iFood não puderam ser comparados com o pedido; confira os nomes abaixo.");
      }
      items = extracted;
      itemsSource = "ifood-cart";
    } else {
      warnings.push(
        "Não foi possível ler a lista de itens na resposta do iFood. Os itens abaixo são os declarados pelo bot — confira também o JSON bruto do carrinho."
      );
      items = expectedItems.map((i) => ({ ids: [i.id], name: i.name ?? i.id, quantity: i.quantity }));
      itemsSource = "bot-declared";
    }

    // 4) Money: cart total and payment amount must equal expectedTotal.
    const totalsFound = findTotals(cartObj);
    const payAmount = paymentAmount(payload);
    let unit: "reais" | "centavos" | null = null;
    if (totalsFound.length) {
      const hit = totalsFound.map((t) => amountMatches(t.raw, expectedTotal)).find(Boolean) ?? null;
      if (!hit) {
        throw new GuardError(
          `O total do carrinho no iFood não é ${formatBRL(expectedTotal)}. Valores encontrados: ${totalsFound
            .map((t) => `${t.path}=${t.raw}`)
            .join(", ")}.`
        );
      }
      unit = hit;
    }
    if (payAmount !== undefined) {
      const hit = amountMatches(payAmount, expectedTotal);
      if (!hit) {
        throw new GuardError(
          `O valor do pagamento (${payAmount}) não corresponde ao total esperado ${formatBRL(expectedTotal)}.`
        );
      }
      if (unit && hit !== unit) {
        throw new GuardError("Total do carrinho e valor do pagamento usam unidades diferentes; recuse por segurança.");
      }
      unit = hit;
    }
    if (!unit) {
      throw new GuardError(
        "Não encontrei o valor total nem no carrinho do iFood nem em paymentSources — sem um valor verificável a compra não pode ser aprovada."
      );
    }

    // One live approval per cart.
    for (const a of this.approvals.values()) {
      if (a.userKey === userKey && a.cartId === cartId && (a.status === "pending" || a.status === "approved")) {
        a.status = "invalidated";
        a.reason = "substituída por um novo pedido de aprovação";
      }
    }

    const cartRec = isObj(cartObj) ? cartObj : undefined;
    const merchantObj = isObj(cartRec?.merchant) ? cartRec.merchant : undefined;
    const deliveryObj = isObj(cartRec?.deliveryMethod)
      ? cartRec.deliveryMethod
      : isObj(cartRec?.delivery)
        ? cartRec.delivery
        : undefined;
    const cartJson = JSON.stringify(cartObj, null, 2);

    const summary: ApprovalSummary = {
      merchantName: str(merchantObj?.name) ?? rec.merchant?.name,
      merchantId: str(merchantObj?.id) ?? rec.merchant?.id,
      deliveryMethod: str(deliveryObj?.id) ?? str(deliveryObj?.mode) ?? str(rec.delivery?.id),
      address: describeAddress(cartRec?.address) ?? describeAddress(rec.address),
      payment: describePayment(payload),
      items,
      itemsSource,
      expectedTotal,
      amountUnit: unit,
      totalsFound,
      paymentAmount: payAmount,
      warnings,
      cartJson: cartJson.length > 40_000 ? `${cartJson.slice(0, 40_000)}\n… (truncado)` : cartJson,
      paymentJson: JSON.stringify({ ...payload, cartRequest: undefined }, null, 2).slice(0, 20_000),
    };

    const t = now();
    const approval: Approval = {
      id: randomBytes(16).toString("hex"),
      userKey,
      cartId,
      cartVersion: rec.version,
      payload,
      summary,
      status: "pending",
      createdAt: t,
      expiresAt: t + (this.cfg.pendingTtlSec ?? 15 * 60),
      pinFailures: 0,
    };
    this.approvals.set(approval.id, approval);
    queueMicrotask(() => this.emit({ type: "requested", approval }));
    console.error(
      `[audit] approval_requested id=${approval.id} user=${userKey.slice(0, 8)} cart=${cartId} total=${expectedTotal.toFixed(2)}`
    );
    return approval;
  }

  /* ------------------------------ lookups ------------------------------ */

  get(id: string): Approval | undefined {
    const a = this.approvals.get(id);
    if (a) this.refreshExpiry(a);
    return a;
  }

  getForUser(userKey: string, id: string): Approval | undefined {
    const a = this.get(id);
    return a && a.userKey === userKey ? a : undefined;
  }

  private refreshExpiry(a: Approval) {
    if ((a.status === "pending" || a.status === "approved") && now() > a.expiresAt) {
      a.reason =
        a.status === "approved" ? "aprovada, mas o checkout não foi feito a tempo" : "prazo de aprovação esgotado";
      a.status = "expired";
    }
  }

  /* ------------------------- human decision ------------------------- */

  pinLocked(): boolean {
    const cutoff = now() - GLOBAL_PIN_WINDOW_SEC;
    this.pinFailures = this.pinFailures.filter((t) => t > cutoff);
    return this.pinFailures.length >= GLOBAL_PIN_FAILS;
  }

  /** Approve with the PIN. Returns null on success, or an error message for the approval page. */
  approve(id: string, pin: string): string | null {
    const a = this.get(id);
    if (!a) return "Aprovação não encontrada.";
    if (a.status !== "pending") return `Esta aprovação não está mais pendente (status: ${a.status}).`;
    if (this.passkeyRequired()) {
      console.error(`[audit] approval_pin_refused_passkey_required id=${a.id}`);
      return "Este servidor só aceita aprovação com passkey (Face ID). O PIN não aprova compras.";
    }
    if (this.pinLocked()) return "Muitas tentativas de PIN erradas. Aprovações bloqueadas por 1 hora.";
    if (!this.verifyPin || !this.verifyPin(pin)) {
      a.pinFailures++;
      this.pinFailures.push(now());
      console.error(`[audit] approval_pin_failed id=${a.id} attempts=${a.pinFailures}`);
      if (a.pinFailures >= PIN_FAILS_PER_APPROVAL) {
        a.status = "rejected";
        a.reason = "PIN incorreto muitas vezes";
        a.decidedBy = "pin-lockout";
        this.emit({ type: "decided", approval: a });
        return "PIN incorreto muitas vezes. Esta aprovação foi cancelada.";
      }
      return "PIN incorreto.";
    }
    return this.finishApproval(a, "pin");
  }

  /**
   * Approve after the caller verified the human out of band: a passkey assertion
   * bound to this approval id, or a tap from the owner's Telegram account.
   * Returns null on success.
   */
  approveVerified(id: string, method: Exclude<ApprovalMethod, "pin">): string | null {
    const a = this.get(id);
    if (!a) return "Aprovação não encontrada.";
    if (a.status !== "pending") return `Esta aprovação não está mais pendente (status: ${a.status}).`;
    if (!this.enabled) return "Checkout está desativado (PIN não configurado).";
    return this.finishApproval(a, method);
  }

  private finishApproval(a: Approval, method: ApprovalMethod): string | null {
    const rec = this.carts.get(this.key(a.userKey, a.cartId));
    if (!rec || rec.version !== a.cartVersion) {
      a.status = "invalidated";
      a.reason = "o carrinho foi alterado";
      this.emit({ type: "decided", approval: a });
      return "O carrinho foi alterado depois deste pedido. Peça ao bot uma nova aprovação.";
    }
    a.status = "approved";
    a.decidedBy = method;
    a.decidedAt = now();
    a.expiresAt = now() + (this.cfg.approvedTtlSec ?? 10 * 60);
    console.error(
      `[audit] approval_approved id=${a.id} method=${method} cart=${a.cartId} total=${a.summary.expectedTotal.toFixed(2)}`
    );
    this.emit({ type: "decided", approval: a });
    return null;
  }

  reject(id: string, by = "web"): string | null {
    const a = this.get(id);
    if (!a) return "Aprovação não encontrada.";
    if (a.status !== "pending" && a.status !== "approved") return `Esta aprovação já está ${a.status}.`;
    a.status = "rejected";
    a.reason = "recusada pelo usuário";
    a.decidedBy = `${by}-reject`;
    a.decidedAt = now();
    console.error(`[audit] approval_rejected id=${a.id} by=${by}`);
    this.emit({ type: "decided", approval: a });
    return null;
  }

  /* --------------------------- checkout --------------------------- */

  /** Atomically consume an approved approval. Throws GuardError if not usable. */
  consume(userKey: string, id: unknown): { cartId: string; payload: Record<string, unknown>; approval: Approval } {
    if (!this.enabled) throw new GuardError("Checkout está desativado (PIN de aprovação não configurado).");
    const approvalId = str(id);
    if (!approvalId) throw new GuardError("approvalId é obrigatório. Use ifood_checkout_request_approval primeiro.");
    const a = this.getForUser(userKey, approvalId);
    if (!a) throw new GuardError("Aprovação não encontrada.");
    if (a.status === "pending") throw new GuardError("O usuário ainda não aprovou esta compra. Aguarde a aprovação no link.");
    if (a.status !== "approved") {
      throw new GuardError(`Esta aprovação não pode ser usada (status: ${a.status}${a.reason ? ` — ${a.reason}` : ""}).`);
    }
    const rec = this.carts.get(this.key(userKey, a.cartId));
    if (!rec || rec.version !== a.cartVersion) {
      a.status = "invalidated";
      a.reason = "o carrinho foi alterado depois da aprovação";
      throw new GuardError("O carrinho foi alterado depois da aprovação. Peça uma nova aprovação.");
    }
    a.status = "used"; // single use — set before any await so it can't be replayed
    console.error(`[audit] checkout_started id=${a.id} cart=${a.cartId}`);
    return { cartId: a.cartId, payload: structuredClone(a.payload), approval: a };
  }

  markResult(id: string, ok: boolean, info: string): void {
    const a = this.approvals.get(id);
    if (!a) return;
    a.status = ok ? "succeeded" : "failed";
    a.result = info.slice(0, 500);
    console.error(`[audit] checkout_${ok ? "succeeded" : "failed"} id=${a.id} cart=${a.cartId}`);
  }

  /** Drop all state for a user (logout / revoke). */
  forgetUser(userKey: string): void {
    for (const [k, c] of this.carts) if (c.userKey === userKey) this.carts.delete(k);
    for (const a of this.approvals.values()) {
      if (a.userKey === userKey && (a.status === "pending" || a.status === "approved")) {
        a.status = "invalidated";
        a.reason = "sessão encerrada";
      }
    }
  }

  sweep(): void {
    const t = now();
    for (const [id, a] of this.approvals) {
      this.refreshExpiry(a);
      if (a.status !== "pending" && a.status !== "approved" && t - a.createdAt > 24 * 3600) this.approvals.delete(id);
    }
    for (const [k, c] of this.carts) if (t - c.updatedAt > 24 * 3600) this.carts.delete(k);
  }

  /** What the bot is allowed to see about an approval. */
  publicView(a: Approval) {
    return {
      approvalId: a.id,
      status: a.status,
      reason: a.reason,
      cartId: a.cartId,
      total: formatBRL(a.summary.expectedTotal),
      expiresAt: new Date(a.expiresAt * 1000).toISOString(),
      approvalUrl: a.status === "pending" ? this.approvalUrl(a.id) : undefined,
      result: a.result,
    };
  }
}

/** Build a guard from CHECKOUT_APPROVAL_PIN_HASH (or legacy CHECKOUT_APPROVAL_PIN) / CHECKOUT_MAX_TOTAL_BRL. */
export function guardFromEnv(approvalBaseUrl: string): CheckoutGuard {
  const pinVerifier = pinVerifierFromEnv();
  const maxRaw = process.env.CHECKOUT_MAX_TOTAL_BRL?.trim();
  let maxTotalBRL: number | undefined;
  if (maxRaw) {
    maxTotalBRL = Number(maxRaw.replace(",", "."));
    if (!Number.isFinite(maxTotalBRL) || maxTotalBRL <= 0) {
      throw new Error("CHECKOUT_MAX_TOTAL_BRL must be a positive number, e.g. 250 or 250.00");
    }
  }
  return new CheckoutGuard({ approvalBaseUrl, pinVerifier, maxTotalBRL });
}
