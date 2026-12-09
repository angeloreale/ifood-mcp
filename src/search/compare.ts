/**
 * Price comparison over iFood's item-tab search
 * (POST /v2/cardstack/search/results?alias=SEARCH_RESULTS_ITEM_TAB_GLOBAL).
 *
 * Observed response shape (2026-12):
 *   sections[].cards[] (cardType MERCHANT_LIST_WITH_ITEMS_CAROUSEL).data.contents[] = merchant {
 *     id, name, distance (km), userRating, available,
 *     deliveryInfo { fee (centavos), timeMinMinutes, timeMaxMinutes, type },
 *     items[] { id, name, available, action "groceries-details?itemUuid=…&merchantUuid=…",
 *               pricing { type: "REGULAR", unitPrice (centavos) } }
 *   }
 * The walker below is generic so other card types (CATALOG_ITEM_LIST…) also work.
 */

export interface PriceOffer {
  item: string;
  itemId?: string;
  merchant?: string;
  merchantId?: string;
  /** Price the customer pays for the item, in reais. */
  price: number;
  /** Price before discount, when iFood reports one. */
  originalPrice?: number;
  pricingType?: string;
  deliveryFee?: number;
  priceWithDelivery?: number;
  deliveryTime?: string;
  distanceKm?: number;
  rating?: number;
  available?: boolean;
  /** The term is only an ingredient/flavour here ("Morango com leite condensado"). Sorted last. */
  otherProduct?: boolean;
  /** Package size parsed from the item name, e.g. "395g". */
  size?: string;
  /** Price per kg or per litre, when the size could be parsed. */
  pricePerKgOrL?: number;
  perUnit?: "kg" | "L";
  /** Pieces in the pack, parsed from the name ("30 comprimidos" → 30). */
  pieces?: number;
  /** What a piece is: comprimido, cápsula, sachê, unidade… */
  pieceName?: string;
  /** Price per piece (per comprimido, cápsula…), in reais, 4 decimals. */
  pricePerPiece?: number;
  /** The term asked for a size (e.g. "500ml") and this item has that amount (g and ml taken as equal). */
  sizeMatch?: boolean;
}

export const MAX_BRANDS = 5;

/** The generic term plus one "term brand" search per brand (deduped, capped). */
export function searchTermsFor(term: string, brands: unknown): string[] {
  // Search without the size ("creme de leite", not "creme de leite 500ml"): the size
  // is matched on our side, and iFood's search finds fewer items with it.
  const base = splitSize(term).base;
  const list = Array.isArray(brands) ? brands : [];
  const out = [base];
  for (const b of list) {
    const brand = String(b ?? "").trim();
    if (!brand) continue;
    const t = `${base} ${brand}`;
    if (!out.some((x) => normalize(x) === normalize(t))) out.push(t);
    if (out.length > MAX_BRANDS) break;
  }
  return out;
}

export interface CompareOptions {
  term: string;
  /** Terms actually searched (generic + brand variants), echoed in the output. */
  searchedTerms?: string[];
  /** "all" = item name must contain every word of the term (default); "any" = no name filter. */
  match?: "all" | "any";
  /** Drop items whose name contains any of these words. */
  exclude?: string[];
  sortBy?: "price" | "price_with_delivery" | "price_per_unit" | "price_per_piece";
  onlyAvailable?: boolean;
  limit?: number;
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);

const STOPWORDS = new Set(["de", "da", "do", "das", "dos", "com", "e", "a", "o", "em", "para", "pra"]);

export function normalize(s: string): string {
  return s.normalize("NFD").replace(/[̀-ͯ]/g, "").toLowerCase();
}

function words(s: string): string[] {
  return normalize(s)
    .split(/[^a-z0-9]+/)
    .filter((w) => w.length > 1 && !STOPWORDS.has(w));
}

/** iFood sends integer centavos (1439 = R$ 14,39); a non-integer is taken as reais. */
function toReais(v: unknown): number | undefined {
  const n = isObj(v) ? (v.value as unknown) : v;
  if (typeof n !== "number" || !Number.isFinite(n) || n < 0) return undefined;
  return Number.isInteger(n) ? n / 100 : n;
}

const round2 = (n: number) => Math.round(n * 100) / 100;

function readPricing(item: Obj): { price?: number; original?: number; type?: string } {
  const pricing = isObj(item.pricing) ? item.pricing : undefined;
  const src: Obj = pricing ?? item;
  const current: number[] = [];
  const before: number[] = [];
  for (const [k, v] of Object.entries(src)) {
    if (!/price|value/i.test(k)) continue;
    const r = toReais(v);
    if (r === undefined || r === 0) continue;
    if (/original|old|from|before|regular|list|max/i.test(k)) before.push(r);
    else current.push(r);
  }
  const price = current.length ? Math.min(...current) : before.length ? Math.min(...before) : undefined;
  const all = [...current, ...before];
  const max = all.length ? Math.max(...all) : undefined;
  return {
    price,
    original: price !== undefined && max !== undefined && max > price ? max : undefined,
    type: typeof pricing?.type === "string" ? pricing.type : undefined,
  };
}

const SIZE_SRC = String.raw`(?:(\d+)\s*(?:x|un\w*\s+de)\s*)?(\d+(?:[.,]\d+)?)\s*(kg|kilos?|g|gr|gramas?|ml|l|lt|litros?)\b`;

/**
 * "creme de leite 500ml" → base "creme de leite", size 500 ml. The size is matched
 * separately, since names write it in many ways ("500 ml", "500ML", "500g").
 */
export function splitSize(term: string): { base: string; size?: ReturnType<typeof parseSize> } {
  const size = parseSize(term);
  if (!size) return { base: term.trim() };
  const base = term.replace(new RegExp(SIZE_SRC, "i"), " ").replace(/\s+/g, " ").trim();
  return base ? { base, size } : { base: term.trim() };
}

/** "Leite Condensado Moça Lata 395g" → 395 g; "Kit 3 x 395g" → 1185 g; "1,5L" → 1.5 L. */
export function parseSize(
  name: string
): { label: string; amount: number; unit: "kg" | "L"; multiplied: boolean } | undefined {
  const n = normalize(name);
  const m = n.match(new RegExp(SIZE_SRC));
  if (!m) return undefined;
  const mult = m[1] ? Number(m[1]) : 1;
  const qty = Number(m[2].replace(",", "."));
  if (!Number.isFinite(qty) || qty <= 0) return undefined;
  const u = m[3];
  const sym = /^(kg|kilo)/.test(u) ? "kg" : /^g/.test(u) ? "g" : u === "ml" ? "ml" : "L";
  const label = `${m[1] ? `${m[1]}x ` : ""}${m[2]}${sym}`;
  const multiplied = !!m[1];
  if (/^(kg|kilo)/.test(u)) return { label, amount: mult * qty, unit: "kg", multiplied };
  if (/^g/.test(u)) return { label, amount: (mult * qty) / 1000, unit: "kg", multiplied };
  if (u === "ml") return { label, amount: (mult * qty) / 1000, unit: "L", multiplied };
  return { label, amount: mult * qty, unit: "L", multiplied };
}

const PIECE_NAMES: [RegExp, string][] = [
  [/^(comprimidos?|comp|cpr|cprs|cp)$/, "comprimido"],
  [/^(capsulas?|caps|cap)$/, "cápsula"],
  [/^(drageas?|drg)$/, "drágea"],
  [/^pastilhas?$/, "pastilha"],
  [/^(saches?|envelopes?|env)$/, "sachê"],
  [/^tabletes?$/, "tablete"],
  [/^ampolas?$/, "ampola"],
  [/^adesivos?$/, "adesivo"],
  [/^(unidades?|un|und|unid)$/, "unidade"],
];

/**
 * Pack count from the name: "Dipirona 500mg 30 Comprimidos" → 30 comprimido,
 * "Paracetamol 750mg c/ 20" → 20 unidade, "Omeprazol 20mg 28 cáps" → 28 cápsula.
 * Doses (500mg, 20mg, 5ml…) are never taken as a count.
 */
export function parsePieces(name: string): { count: number; name: string } | undefined {
  const n = normalize(name).replace(/[^a-z0-9/]+/g, " ");
  const re = /\b(\d{1,4})\s*([a-z]+)\b/g;
  for (let m = re.exec(n); m; m = re.exec(n)) {
    const piece = PIECE_NAMES.find(([rx]) => rx.test(m![2]));
    const count = Number(m[1]);
    if (piece && count > 0) return { count, name: piece[1] };
  }
  const cw = n.match(/\b(?:c\/|com|cx|caixa com|caixa c\/)\s*(\d{1,4})\b(?!\s*(?:mg|mcg|g|kg|ml|l|ui)\b)/);
  if (cw && Number(cw[1]) > 0) return { count: Number(cw[1]), name: "unidade" };
  return undefined;
}

/**
 * True when the term is only an ingredient/flavour of another product:
 * "Morango com leite condensado", "Suspiro de leite condensado", "Bolo sabor chocolate".
 */
export function looksLikeOtherProduct(name: string, term: string): boolean {
  const n = ` ${normalize(name).replace(/[^a-z0-9]+/g, " ").trim()} `;
  const t = normalize(term).replace(/[^a-z0-9]+/g, " ").trim();
  if (!t) return false;
  const at = n.indexOf(` ${t} `);
  if (at < 0) return false;
  const before = n.slice(0, at).trim().split(" ");
  const prev = before[before.length - 1] ?? "";
  return before.length > 0 && prev !== "" && /^(com|de|da|do|sabor|ao|recheio|recheado|cobertura|coberto)$/.test(prev);
}

function merchantIdFromAction(action: unknown): string | undefined {
  if (typeof action !== "string") return undefined;
  const m = action.match(/merchantUuid=([A-Za-z0-9-]+)/) ?? action.match(/identifier=([A-Za-z0-9-]+)/);
  return m?.[1];
}

function looksLikeItem(o: Obj): boolean {
  return typeof o.name === "string" && (isObj(o.pricing) || typeof o.unitPrice === "number" || typeof o.price === "number");
}

function looksLikeMerchant(o: Obj): boolean {
  return typeof o.name === "string" && Array.isArray(o.items) && (isObj(o.deliveryInfo) || typeof o.distance === "number" || /groceries\?|merchant/.test(String(o.action ?? "")));
}

/** Pulls every priced item out of an iFood search response, with its store. */
export function extractOffers(data: unknown): { offers: PriceOffer[]; hasMore: boolean } {
  const offers: PriceOffer[] = [];
  let hasMore = false;
  const seen = new Set<string>();

  const visit = (node: unknown, merchant: Obj | undefined, depth: number) => {
    if (depth > 40) return;
    if (Array.isArray(node)) {
      for (const n of node) visit(n, merchant, depth + 1);
      return;
    }
    if (!isObj(node)) return;
    if (node.cardType === "NEXT_CONTENT") hasMore = true;

    if (looksLikeMerchant(node)) merchant = node;
    else if (looksLikeItem(node)) {
      const { price, original, type } = readPricing(node);
      if (price !== undefined) {
        const m = merchant;
        const dInfo = isObj(m?.deliveryInfo) ? m.deliveryInfo : undefined;
        const fee = dInfo ? toReais(dInfo.fee) : undefined;
        const tMin = dInfo?.timeMinMinutes, tMax = dInfo?.timeMaxMinutes;
        const pieces = parsePieces(node.name as string);
        let size = parseSize(node.name as string);
        // "Kit 12 Sachês 100g" = 12 × 100g: the size is per piece.
        if (size && !size.multiplied && pieces && pieces.count > 1) {
          size = { ...size, label: `${pieces.count}x ${size.label}`, amount: size.amount * pieces.count, multiplied: true };
        }
        const offer: PriceOffer = {
          item: node.name as string,
          itemId: typeof node.id === "string" ? node.id : undefined,
          merchant: typeof m?.name === "string" ? m.name : undefined,
          merchantId: (typeof m?.id === "string" ? m.id : undefined) ?? merchantIdFromAction(node.action),
          price: round2(price),
          originalPrice: original !== undefined ? round2(original) : undefined,
          pricingType: type,
          deliveryFee: fee !== undefined ? round2(fee) : undefined,
          priceWithDelivery: fee !== undefined ? round2(price + fee) : undefined,
          deliveryTime: typeof tMin === "number" && typeof tMax === "number" ? `${tMin}-${tMax} min` : undefined,
          distanceKm: typeof m?.distance === "number" ? round2(m.distance) : undefined,
          rating: typeof m?.userRating === "number" ? Math.round(m.userRating * 10) / 10 : undefined,
          available: typeof node.available === "boolean" ? node.available : undefined,
          size: size?.label,
          pricePerKgOrL: size ? round2(price / size.amount) : undefined,
          perUnit: size?.unit,
        };
        if (pieces && pieces.count > 1) {
          offer.pieces = pieces.count;
          offer.pieceName = pieces.name;
          offer.pricePerPiece = Math.round((price / pieces.count) * 10000) / 10000;
        }
        const key = `${offer.merchantId}|${offer.itemId ?? offer.item}`;
        if (!seen.has(key)) {
          seen.add(key);
          offers.push(offer);
        }
      }
      return; // an item has no nested items
    }
    for (const v of Object.values(node)) visit(v, merchant, depth + 1);
  };

  visit(data, undefined, 0);
  return { offers, hasMore };
}

export function comparePrices(data: unknown, opts: CompareOptions) {
  const { offers, hasMore } = extractOffers(data);
  const { base, size: wanted } = splitSize(opts.term);
  const termWords = words(base);
  const exclude = (opts.exclude ?? []).map(normalize).filter(Boolean);
  const match = opts.match ?? "all";

  const kept = offers.filter((o) => {
    const name = normalize(o.item);
    if (match === "all" && !termWords.every((w) => name.includes(w))) return false;
    if (exclude.some((x) => name.includes(x))) return false;
    if (opts.onlyAvailable && o.available === false) return false;
    return true;
  });

  const sortBy = opts.sortBy ?? "price";
  const key = (o: PriceOffer): number =>
    sortBy === "price_with_delivery"
      ? o.priceWithDelivery ?? Infinity
      : sortBy === "price_per_unit"
        ? o.pricePerKgOrL ?? Infinity
        : sortBy === "price_per_piece"
          ? o.pricePerPiece ?? Infinity
        : o.price;
  for (const o of kept) {
    if (looksLikeOtherProduct(o.item, base)) o.otherProduct = true;
    if (wanted) {
      const got = parseSize(o.item);
      o.sizeMatch = !!got && Math.abs(got.amount - wanted.amount) <= wanted.amount * 0.03;
    }
  }
  kept.sort(
    (a, b) =>
      Number(!!a.otherProduct) - Number(!!b.otherProduct) ||
      Number(!!b.sizeMatch) - Number(!!a.sizeMatch) || // the size asked for comes first
      key(a) - key(b) ||
      a.price - b.price
  );

  const limit = Math.min(Math.max(1, Math.floor(opts.limit ?? 15)), 100);
  const realProducts = kept.filter((o) => !o.otherProduct).length;
  const notes: string[] = [];
  if (wanted && realProducts > 0 && !kept.some((o) => o.sizeMatch && !o.otherProduct)) {
    notes.push(
      `No offer in exactly ${wanted.label} was found; other sizes are listed. Tell the user, and compare pricePerKgOrL (sortBy price_per_unit).`
    );
  }
  if (realProducts === 0) {
    notes.push(
      opts.searchedTerms && opts.searchedTerms.length > 1
        ? "No offer of the product itself was found, even with the brands given. Try other brands or a different wording."
        : "No offer of the product itself was found. iFood's generic search is often noisy: call again with brands (e.g. brands: ['nestle','italac','piracanjuba']), which also searches '<term> <brand>'."
    );
  }
  return {
    term: opts.term,
    ...(wanted ? { wantedSize: wanted.label } : {}),
    searchedTerms: opts.searchedTerms ?? [base],
    currency: "BRL (reais)",
    sortedBy: sortBy,
    totalFound: offers.length,
    matched: kept.length,
    droppedByNameFilter: offers.length - kept.length,
    moreResultsAvailable: hasMore,
    offers: kept.slice(0, limit),
    notes: [
      ...notes,
      "otherProduct=true marks items where the term is only an ingredient/flavour (e.g. 'Morango com leite condensado'); they are listed last. Still judge by name, or pass exclude.",
      "Package sizes differ: compare pricePerKgOrL (sortBy price_per_unit) for groceries, and pricePerPiece (sortBy price_per_piece: per comprimido, cápsula…) for pharmacy packs.",
      "available=false is iFood's own flag; confirm with ifood_item_detail before adding to a cart.",
    ],
  };
}
