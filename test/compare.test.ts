import { test, before } from "node:test";
import assert from "node:assert/strict";

const { comparePrices, extractOffers, parseSize, parsePieces, looksLikeOtherProduct, searchTermsFor } = await import("../src/search/compare.ts");
const { executeTool, toolDefinitions } = await import("../src/index.ts");
const { ifoodHttp } = await import("../src/security/net.ts");

// Same shape as a real SEARCH_RESULTS_ITEM_TAB_GLOBAL response (fictional stores and items).
const store = (id: string, name: string, fee: number, items: unknown[]) => ({
  action: `groceries?identifier=${id}&name=x`,
  available: true,
  currency: "BRL",
  deliveryInfo: { fee, timeMaxMinutes: 40, timeMinMinutes: 30, type: "DELIVERY", deliveryMode: "DEFAULT" },
  distance: 1.5,
  id,
  name,
  userRating: 4.700000095367432,
  items,
});
const item = (id: string, name: string, cents: number, extra: Record<string, unknown> = {}) => ({
  action: `groceries-details?itemUuid=${id}&merchantUuid=m`,
  available: true,
  id,
  name,
  pricing: { type: "REGULAR", unitPrice: cents, ...extra },
});
const response = {
  alias: "SEARCH_RESULTS_ITEM_TAB_GLOBAL",
  sections: [
    {
      type: "CARDS",
      cards: [
        {
          cardType: "MERCHANT_LIST_WITH_ITEMS_CAROUSEL",
          data: {
            contents: [
              store("m-a", "Mercado A", 999, [
                item("i1", "Leite Condensado Marca X Lata 395g", 1439),
                item("i2", "Morango com leite condensado", 960),
              ]),
              store("m-b", "Mercado B", 0, [
                item("i3", "Leite Condensado Marca Y Caixa 270g", 699),
                item("i4", "Creme de Leite 200g", 499),
              ]),
              store("m-c", "Mercado C", 1800, [item("i5", "Leite Condensado Marca X 395g", 1599, { promotionalPrice: 1299 })]),
            ],
          },
        },
      ],
    },
  ],
};

test("extracts every priced item with its store (centavos → reais)", () => {
  const { offers, hasMore } = extractOffers(response);
  assert.equal(offers.length, 5);
  assert.equal(hasMore, false);
  const x = offers.find((o) => o.itemId === "i1")!;
  assert.equal(x.price, 14.39);
  assert.equal(x.merchant, "Mercado A");
  assert.equal(x.merchantId, "m-a");
  assert.equal(x.deliveryFee, 9.99);
  assert.equal(x.priceWithDelivery, 24.38);
  assert.equal(x.deliveryTime, "30-40 min");
  assert.equal(x.rating, 4.7);
});

test("promotional price is the price paid; original kept", () => {
  const o = extractOffers(response).offers.find((o) => o.itemId === "i5")!;
  assert.equal(o.price, 12.99);
  assert.equal(o.originalPrice, 15.99);
});

test("cheapest first, name filter drops unrelated items, flavours go last", () => {
  const r = comparePrices(response, { term: "leite condensado" });
  assert.deepEqual(
    r.offers.map((o) => o.itemId),
    ["i3", "i5", "i1", "i2"] // i4 (creme de leite) dropped; i2 (morango com…) last
  );
  assert.equal(r.droppedByNameFilter, 1);
  assert.equal(r.offers.at(-1)!.otherProduct, true);
});

test("sort by price with delivery and by price per kg", () => {
  assert.equal(comparePrices(response, { term: "leite condensado", sortBy: "price_with_delivery" }).offers[0].itemId, "i3");
  const perKg = comparePrices(response, { term: "leite condensado", sortBy: "price_per_unit" }).offers;
  assert.equal(perKg[0].itemId, "i3"); // 6.99 / 0.27 = 25.89/kg
  assert.equal(perKg[0].pricePerKgOrL, 25.89);
  assert.equal(perKg[1].itemId, "i5"); // 12.99 / 0.395 = 32.89/kg
});

test("exclude words", () => {
  const r = comparePrices(response, { term: "leite condensado", exclude: ["marca x"] });
  assert.deepEqual(r.offers.map((o) => o.itemId), ["i3", "i2"]);
});

test("size parsing", () => {
  assert.deepEqual(parseSize("Leite Condensado Lata 395g"), { label: "395g", amount: 0.395, unit: "kg", multiplied: false });
  assert.equal(parseSize("Suspiro 200 Gramas")?.label, "200g");
  assert.equal(parseSize("Refrigerante 1,5L")?.amount, 1.5);
  assert.equal(parseSize("Kit 3 x 395g")?.amount, 1.185);
  assert.equal(parseSize("Leite 1 Litro")?.unit, "L");
  assert.equal(parseSize("Água 500ml")?.amount, 0.5);
  assert.equal(parseSize("Pão francês"), undefined);
});

test("other-product detection", () => {
  assert.equal(looksLikeOtherProduct("Maracujá com Leite Condensado", "leite condensado"), true);
  assert.equal(looksLikeOtherProduct("Suspiro de Leite Condensado 200g", "leite condensado"), true);
  assert.equal(looksLikeOtherProduct("Leite Condensado Moça 395g", "leite condensado"), false);
  assert.equal(looksLikeOtherProduct("Moça Leite Condensado 395g", "leite condensado"), false);
});

test("tool calls the items tab and returns the compact comparison", async () => {
  const calls: { params?: Record<string, string>; url?: string }[] = [];
  (ifoodHttp as unknown as { request: (c: unknown) => Promise<unknown> }).request = async (c) => {
    calls.push(c as { params?: Record<string, string> });
    return { status: 200, data: response };
  };
  const provider = { async getValidToken() { return { token: "t", accountId: "acc" }; } };
  const def = toolDefinitions.find((d) => d.name === "ifood_compare_prices")!;
  const r = await executeTool(def, { term: "leite condensado", latitude: -23.5, longitude: -46.6, size: 999 }, provider);
  assert.equal(r.isError, undefined);
  assert.equal(calls[0].params?.alias, "SEARCH_RESULTS_ITEM_TAB_GLOBAL");
  assert.equal(calls[0].params?.size, "100");
  const out = JSON.parse((r.content[0] as { text: string }).text);
  assert.equal(out.offers[0].itemId, "i3");

  const search = toolDefinitions.find((d) => d.name === "ifood_search")!;
  await executeTool(search, { term: "x", latitude: 1, longitude: 1, tab: "items" }, provider);
  assert.equal(calls[1].params?.alias, "SEARCH_RESULTS_ITEM_TAB_GLOBAL");
  await executeTool(search, { term: "x", latitude: 1, longitude: 1 }, provider);
  assert.equal(calls[2].params?.alias, "SEARCH_RESULTS_MERCHANT_TAB_GLOBAL");
});

test("brands: searches term + each brand, merges and dedupes", async () => {
  const seen: string[] = [];
  (ifoodHttp as unknown as { request: (c: unknown) => Promise<unknown> }).request = async (c) => {
    const term = (c as { params: Record<string, string> }).params.term;
    seen.push(term);
    if (term === "creme de leite") return { status: 200, data: { sections: [store("m-a", "Mercado A", 0, [item("j1", "Pão de queijo", 900)])] } };
    if (term === "creme de leite nestle") return { status: 200, data: { sections: [store("m-a", "Mercado A", 0, [item("j2", "Creme de Leite Nestlé 200g", 459)])] } };
    if (term === "creme de leite italac") throw new Error("boom");
    return { status: 200, data: { sections: [store("m-b", "Mercado B", 0, [item("j2b", "Creme de Leite Piracanjuba 200g", 399), item("j2", "Creme de Leite Nestlé 200g", 459)])] } };
  };
  const provider = { async getValidToken() { return { token: "t", accountId: "acc" }; } };
  const def = toolDefinitions.find((d) => d.name === "ifood_compare_prices")!;

  // Generic search alone finds nothing real → hint to use brands.
  let out = JSON.parse((await executeTool(def, { term: "creme de leite", latitude: 1, longitude: 1 }, provider)).content[0].text as string);
  assert.equal(out.offers.length, 0);
  assert.match(out.notes[0], /brands/);

  seen.length = 0;
  out = JSON.parse(
    (await executeTool(def, { term: "creme de leite", latitude: 1, longitude: 1, brands: ["nestle", "Nestle", "italac", "piracanjuba"] }, provider))
      .content[0].text as string
  );
  assert.deepEqual(seen, ["creme de leite", "creme de leite nestle", "creme de leite italac", "creme de leite piracanjuba"]);
  assert.deepEqual(out.offers.map((o: { itemId: string; merchantId: string }) => `${o.itemId}@${o.merchantId}`), ["j2b@m-b", "j2@m-a", "j2@m-b"]);
  assert.equal(out.searchedTerms.length, 4);
});

test("brands: a rate limit (429) stops the remaining brand searches", async () => {
  const { AxiosError } = await import("axios");
  const seen: string[] = [];
  (ifoodHttp as unknown as { request: (c: unknown) => Promise<unknown> }).request = async (c) => {
    const term = (c as { params: Record<string, string> }).params.term;
    seen.push(term);
    if (term === "creme de leite nestle") {
      throw new AxiosError("Too Many Requests", "ERR_BAD_REQUEST", undefined, undefined, { status: 429, data: {} } as never);
    }
    return { status: 200, data: { sections: [store("m-a", "Mercado A", 0, [item("j1", "Creme de Leite Italac 200g", 399)])] } };
  };
  const provider = { async getValidToken() { return { token: "t", accountId: "acc" }; } };
  const def = toolDefinitions.find((d) => d.name === "ifood_compare_prices")!;
  const r = await executeTool(def, { term: "creme de leite", latitude: 1, longitude: 1, brands: ["nestle", "italac", "piracanjuba"] }, provider);
  assert.equal(r.isError, undefined);
  assert.deepEqual(seen, ["creme de leite", "creme de leite nestle"]);
});

test("size in the term: names written '500 ml' / '500G' still match, the size asked for comes first", () => {
  const data = {
    sections: [
      store("m-a", "Mercado A", 0, [
        item("k1", "Creme de Leite Nestlé 200g", 399),
        item("k2", "Creme de Leite Fresco Président 500 ml", 2490),
        item("k3", "CREME DE LEITE ITALAC 500G", 1890),
        item("k4", "Torta com Creme de Leite 500g", 990),
      ]),
    ],
  };
  const out = comparePrices(data, { term: "creme de leite 500ml" });
  assert.equal(out.wantedSize, "500ml");
  assert.deepEqual(out.searchedTerms, ["creme de leite"]);
  assert.deepEqual(out.offers.map((o) => o.itemId), ["k3", "k2", "k1", "k4"]);
  assert.equal(out.offers[0].sizeMatch, true);
  assert.equal(out.offers[2].sizeMatch, false);
  assert.ok(!out.notes[0].startsWith("No offer"));

  const none = comparePrices({ sections: [store("m-a", "Mercado A", 0, [item("k1", "Creme de Leite Nestlé 200g", 399)])] }, { term: "creme de leite 500ml" });
  assert.equal(none.offers.length, 1);
  assert.match(none.notes[0], /exactly 500ml/);
});

test("searchTermsFor drops the size from what is sent to iFood", () => {
  assert.deepEqual(searchTermsFor("creme de leite 500ml", ["nestle"]), ["creme de leite", "creme de leite nestle"]);
});

test("brand list is capped", () => {
  assert.equal(searchTermsFor("x", ["a", "b", "c", "d", "e", "f", "g"]).length, 6);
  assert.deepEqual(searchTermsFor("x", undefined), ["x"]);
});

test("pieces parsing (pharmacy packs); doses are not counts", () => {
  assert.deepEqual(parsePieces("Dipirona Monoidratada 500mg 30 Comprimidos"), { count: 30, name: "comprimido" });
  assert.deepEqual(parsePieces("Omeprazol 20mg 28 Cáps"), { count: 28, name: "cápsula" });
  assert.deepEqual(parsePieces("Paracetamol 750mg c/ 20"), { count: 20, name: "unidade" });
  assert.deepEqual(parsePieces("Dorflex 10 cpr"), { count: 10, name: "comprimido" });
  assert.deepEqual(parsePieces("Sal de Fruta 2 Envelopes 5g"), { count: 2, name: "sachê" });
  assert.equal(parsePieces("Dipirona 500mg/ml Gotas 20ml"), undefined);
  assert.equal(parsePieces("Ibuprofeno 400mg"), undefined);
  assert.equal(parsePieces("Leite Condensado 395g"), undefined);
});

test("price per piece: the big box wins when it is cheaper per comprimido", () => {
  const pharmacy = {
    sections: [
      store("f-a", "Farmácia A", 500, [item("d10", "Dipirona 500mg 10 Comprimidos", 590), item("d30", "Dipirona 500mg 30 Comprimidos", 1290)]),
      store("f-b", "Farmácia B", 0, [item("dg", "Dipirona 500mg/ml Gotas 20ml", 690)]),
    ],
  };
  const byPrice = comparePrices(pharmacy, { term: "dipirona" }).offers;
  assert.equal(byPrice[0].itemId, "d10");
  const byPiece = comparePrices(pharmacy, { term: "dipirona", sortBy: "price_per_piece" }).offers;
  assert.deepEqual(byPiece.map((o) => o.itemId), ["d30", "d10", "dg"]);
  assert.equal(byPiece[0].pricePerPiece, 0.43);
  assert.equal(byPiece[0].pieceName, "comprimido");
  assert.equal(byPiece[2].pricePerPiece, undefined); // drops: no piece count
});

test("pet: ração per kg, and a kit of sachês is priced on the whole kit", () => {
  const pet = {
    sections: [
      store("p-a", "Pet A", 0, [
        item("r10", "Ração Marca Z Cães Adultos 10,1kg", 18990),
        item("r3", "Ração Marca Z Cães Adultos 3kg", 6490),
        item("s12", "Kit 12 Sachês Marca Z Cães 100g", 3000),
      ]),
    ],
  };
  const o = comparePrices(pet, { term: "marca z", sortBy: "price_per_unit" }).offers;
  assert.deepEqual(o.map((x) => x.itemId), ["r10", "r3", "s12"]);
  assert.equal(o[0].pricePerKgOrL, 18.8); // 189.90 / 10.1
  const kit = o.find((x) => x.itemId === "s12")!;
  assert.equal(kit.size, "12x 100g");
  assert.equal(kit.pricePerKgOrL, 25); // 30.00 / 1.2kg, not 30.00 / 0.1kg
  assert.equal(kit.pricePerPiece, 2.5);
});
