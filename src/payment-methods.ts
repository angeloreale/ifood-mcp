/**
 * iFood's payment-method lists are huge (~100k characters for ~30 entries:
 * almost all of it is `token_configuration`, internal tokenisation settings
 * nobody needs to pick a method). An assistant only sees the start of such a
 * reply, so the method it wants (often PIX, mid-list) is lost. Keep only what
 * is needed to choose, and allow filtering by method/brand/name.
 */

export type CompactPaymentMethod = {
  id: string;
  name: string;
  method?: string;
  type?: string;
  brand?: string;
  liability?: string;
  installments?: number;
  /** Small card details, when iFood sends them for a saved card (e.g. last digits). */
  card?: Record<string, unknown>;
};

const CARD_KEY = /card|last|digit|holder|expir|nickname|alias|masked/i;

function str(v: unknown): string | undefined {
  return typeof v === "string" && v ? v : undefined;
}
function nameOf(v: unknown): string | undefined {
  if (typeof v === "string") return v || undefined;
  if (v && typeof v === "object") return str((v as Record<string, unknown>).name);
  return undefined;
}

function findList(data: unknown): unknown[] | null {
  if (Array.isArray(data)) return data;
  if (data && typeof data === "object") {
    const o = data as Record<string, unknown>;
    for (const k of ["paymentMethods", "payment_methods", "methods", "items", "data"]) {
      if (Array.isArray(o[k])) return o[k] as unknown[];
    }
  }
  return null;
}

function compactOne(raw: unknown): CompactPaymentMethod | null {
  if (!raw || typeof raw !== "object") return null;
  const o = raw as Record<string, unknown>;
  const id = str(o.id);
  if (!id) return null;
  const out: CompactPaymentMethod = { id, name: str(o.name) ?? nameOf(o.brand) ?? nameOf(o.method) ?? "?" };
  const method = nameOf(o.method);
  if (method) out.method = method;
  const type = nameOf(o.type);
  if (type) out.type = type;
  const brand = nameOf(o.brand);
  if (brand) out.brand = brand;
  const liability = str(o.liability);
  if (liability) out.liability = liability;
  const inst = o.installment as { enabled?: unknown; max_installments?: unknown } | undefined;
  if (inst && inst.enabled === true && typeof inst.max_installments === "number") out.installments = inst.max_installments;
  const card: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(o)) {
    if (k === "token_configuration" || !CARD_KEY.test(k)) continue;
    const s = JSON.stringify(v);
    if (s !== undefined && s.length <= 300) card[k] = v;
  }
  if (Object.keys(card).length) out.card = card;
  return out;
}

/**
 * Compact list, optionally filtered: `filter` matches method, brand or name
 * (case-insensitive, e.g. "pix", "credit", "visa"). Unknown shapes pass through.
 */
export function compactPaymentMethods(data: unknown, filter?: unknown): unknown {
  const list = findList(data);
  if (!list) return data;
  const all = list.map(compactOne).filter((m): m is CompactPaymentMethod => m !== null);
  const f = typeof filter === "string" ? filter.trim().toLowerCase() : "";
  const picked = f
    ? all.filter((m) => [m.method, m.brand, m.name].some((v) => v?.toLowerCase().includes(f)))
    : all;
  return {
    count: picked.length,
    ...(f ? { filter: f, totalBeforeFilter: all.length } : {}),
    paymentMethods: picked,
    note: "Use the id with ifood_cart_set_payment_method. PIX is method 'PIX'.",
  };
}
