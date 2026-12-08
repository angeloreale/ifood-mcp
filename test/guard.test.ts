import { test } from "node:test";
import assert from "node:assert/strict";

import { CheckoutGuard, GuardError, amountMatches, findTotals, extractItems } from "../src/checkout/guard.ts";

const PIN = "482913";
const USER = "user-1";

function cartResponse(over: Record<string, unknown> = {}) {
  return {
    id: "cart-1",
    merchant: { id: "m1", name: "Burger Place" },
    items: [
      { id: "line-1", itemId: "item-a", name: "Whopper", quantity: 2, unitPrice: 25, totalPrice: 50 },
      { id: "line-2", itemId: "item-b", name: "Coca 350ml", quantity: 1, unitPrice: 7.9, totalPrice: 7.9 },
    ],
    deliveryFee: { value: 5 },
    total: { value: 62.9 },
    ...over,
  };
}

const createArgs = {
  merchant: { id: "m1", name: "Burger Place" },
  items: [
    { id: "item-a", quantity: 2 },
    { id: "item-b", quantity: 1 },
  ],
};

const expectedItems = [
  { id: "item-a", quantity: 2, name: "Whopper" },
  { id: "item-b", quantity: 1, name: "Coca" },
];

function payload(amount = 62.9) {
  return { paymentSources: { sources: [{ type: "CREDIT", amount }] }, signature: "sig" };
}

function setup(cart: unknown = cartResponse(), cfg: Partial<ConstructorParameters<typeof CheckoutGuard>[0]> = {}) {
  const g = new CheckoutGuard({ approvalBaseUrl: "https://mcp.example", pin: PIN, ...cfg });
  g.recordCartCreate(USER, createArgs, cart);
  return g;
}

test("happy path: request → approve with PIN → consume once", () => {
  const g = setup();
  const a = g.requestApproval(USER, { cartId: "cart-1", checkoutPayload: payload(), expectedItems, expectedTotal: 62.9 });
  assert.equal(a.status, "pending");
  assert.equal(a.summary.itemsSource, "ifood-cart");
  assert.equal(a.summary.amountUnit, "reais");
  assert.match(g.approvalUrl(a.id), /^https:\/\/mcp\.example\/checkout\/approve\/[a-f0-9]{32}$/);
  // server attached the iFood cart as cartRequest
  assert.deepEqual(JSON.parse(a.payload.cartRequest as string), cartResponse());

  assert.throws(() => g.consume(USER, a.id), /ainda não aprovou/);
  assert.equal(g.approve(a.id, PIN), null);
  const { cartId, payload: p } = g.consume(USER, a.id);
  assert.equal(cartId, "cart-1");
  assert.equal(p.signature, "sig");
  assert.throws(() => g.consume(USER, a.id), /status: used/);
});

test("checkout is disabled without a PIN", () => {
  const g = new CheckoutGuard({ approvalBaseUrl: "x" });
  assert.equal(g.enabled, false);
  assert.throws(
    () => g.requestApproval(USER, { cartId: "c", checkoutPayload: {}, expectedItems, expectedTotal: 1 }),
    /desativado/
  );
});

test("PIN shorter than 6 chars is refused at startup", () => {
  assert.throws(() => new CheckoutGuard({ approvalBaseUrl: "x", pin: "123" }));
});

test("bot-declared items must equal the items it put in the cart", () => {
  const g = setup();
  assert.throws(
    () =>
      g.requestApproval(USER, {
        cartId: "cart-1",
        checkoutPayload: payload(),
        expectedItems: [{ id: "item-a", quantity: 1 }, { id: "item-b", quantity: 1 }],
        expectedTotal: 62.9,
      }),
    /Itens divergentes/
  );
});

test("iFood cart with an extra item is refused", () => {
  const cart = cartResponse();
  (cart.items as unknown[]).push({ itemId: "item-z", name: "Sobremesa", quantity: 1, totalPrice: 10 });
  const g = setup(cart);
  assert.throws(
    () => g.requestApproval(USER, { cartId: "cart-1", checkoutPayload: payload(), expectedItems, expectedTotal: 62.9 }),
    GuardError
  );
});

test("iFood cart with a different quantity is refused", () => {
  const cart = cartResponse();
  (cart.items as Record<string, unknown>[])[0].quantity = 3;
  const g = setup(cart);
  assert.throws(
    () => g.requestApproval(USER, { cartId: "cart-1", checkoutPayload: payload(), expectedItems, expectedTotal: 62.9 }),
    /não bate/
  );
});

test("wrong expected total is refused", () => {
  const g = setup();
  assert.throws(
    () => g.requestApproval(USER, { cartId: "cart-1", checkoutPayload: payload(), expectedItems, expectedTotal: 57.9 }),
    /total do carrinho/
  );
});

test("payment amount different from total is refused", () => {
  const g = setup();
  assert.throws(
    () => g.requestApproval(USER, { cartId: "cart-1", checkoutPayload: payload(99), expectedItems, expectedTotal: 62.9 }),
    /valor do pagamento/
  );
});

test("amounts in centavos are understood", () => {
  const g = setup(cartResponse({ total: 6290 }));
  const a = g.requestApproval(USER, { cartId: "cart-1", checkoutPayload: payload(6290), expectedItems, expectedTotal: 62.9 });
  assert.equal(a.summary.amountUnit, "centavos");
});

test("no verifiable total anywhere → refused (fail closed)", () => {
  const cart = cartResponse();
  delete (cart as Record<string, unknown>).total;
  const g = setup(cart);
  assert.throws(
    () =>
      g.requestApproval(USER, {
        cartId: "cart-1",
        checkoutPayload: { paymentSources: { sources: [{ type: "PIX" }] } },
        expectedItems,
        expectedTotal: 62.9,
      }),
    /Não encontrei o valor total/
  );
});

test("tampered cartRequest is refused", () => {
  const g = setup();
  const tampered = cartResponse({ total: { value: 1 } });
  assert.throws(
    () =>
      g.requestApproval(USER, {
        cartId: "cart-1",
        checkoutPayload: { ...payload(), cartRequest: JSON.stringify(tampered) },
        expectedItems,
        expectedTotal: 62.9,
      }),
    /não corresponde/
  );
});

test("exact cartRequest copy (key order irrelevant) is accepted", () => {
  const g = setup();
  const c = cartResponse();
  const reordered = Object.fromEntries(Object.entries(c).reverse());
  const a = g.requestApproval(USER, {
    cartId: "cart-1",
    checkoutPayload: { ...payload(), cartRequest: JSON.stringify(reordered) },
    expectedItems,
    expectedTotal: 62.9,
  });
  assert.equal(a.status, "pending");
});

test("extra payload fields (tip, coupon…) are refused", () => {
  const g = setup();
  assert.throws(
    () =>
      g.requestApproval(USER, {
        cartId: "cart-1",
        checkoutPayload: { ...payload(), tip: 50 },
        expectedItems,
        expectedTotal: 62.9,
      }),
    /não permitidos: tip/
  );
});

test("max total cap", () => {
  const g = setup(cartResponse(), { maxTotalBRL: 50 });
  assert.throws(
    () => g.requestApproval(USER, { cartId: "cart-1", checkoutPayload: payload(), expectedItems, expectedTotal: 62.9 }),
    /excede o limite/
  );
});

test("unknown cart / other user's cart is refused", () => {
  const g = setup();
  assert.throws(
    () => g.requestApproval("someone-else", { cartId: "cart-1", checkoutPayload: payload(), expectedItems, expectedTotal: 62.9 }),
    /Carrinho desconhecido/
  );
});

test("changing the cart after approval invalidates it", () => {
  const g = setup();
  const a = g.requestApproval(USER, { cartId: "cart-1", checkoutPayload: payload(), expectedItems, expectedTotal: 62.9 });
  assert.equal(g.approve(a.id, PIN), null);
  g.cartWillChange(USER, "cart-1");
  assert.throws(() => g.consume(USER, a.id), /invalidated/);
});

test("changing the cart while pending makes approval impossible", () => {
  const g = setup();
  const a = g.requestApproval(USER, { cartId: "cart-1", checkoutPayload: payload(), expectedItems, expectedTotal: 62.9 });
  g.cartWillChange(USER, "cart-1");
  assert.match(g.approve(a.id, PIN) ?? "", /não está mais pendente/);
});

test("wrong PIN: 5 strikes cancels the approval", () => {
  const g = setup();
  const a = g.requestApproval(USER, { cartId: "cart-1", checkoutPayload: payload(), expectedItems, expectedTotal: 62.9 });
  for (let i = 0; i < 4; i++) assert.equal(g.approve(a.id, "000000"), "PIN incorreto.");
  assert.match(g.approve(a.id, "000000") ?? "", /cancelada/);
  assert.match(g.approve(a.id, PIN) ?? "", /não está mais pendente/);
});

test("global PIN lockout after 10 failures across approvals", () => {
  const g = setup();
  for (let i = 0; i < 2; i++) {
    const a = g.requestApproval(USER, { cartId: "cart-1", checkoutPayload: payload(), expectedItems, expectedTotal: 62.9 });
    for (let j = 0; j < 5; j++) g.approve(a.id, "nope-nope");
  }
  const a = g.requestApproval(USER, { cartId: "cart-1", checkoutPayload: payload(), expectedItems, expectedTotal: 62.9 });
  assert.match(g.approve(a.id, PIN) ?? "", /bloqueadas/);
});

test("a new approval request supersedes the previous one", () => {
  const g = setup();
  const a1 = g.requestApproval(USER, { cartId: "cart-1", checkoutPayload: payload(), expectedItems, expectedTotal: 62.9 });
  const a2 = g.requestApproval(USER, { cartId: "cart-1", checkoutPayload: payload(), expectedItems, expectedTotal: 62.9 });
  assert.equal(g.get(a1.id)?.status, "invalidated");
  assert.equal(g.get(a2.id)?.status, "pending");
});

test("approval expires", () => {
  const g = new CheckoutGuard({ approvalBaseUrl: "x", pin: PIN, pendingTtlSec: -1 });
  g.recordCartCreate(USER, createArgs, cartResponse());
  const a = g.requestApproval(USER, { cartId: "cart-1", checkoutPayload: payload(), expectedItems, expectedTotal: 62.9 });
  assert.equal(g.get(a.id)?.status, "expired");
});

test("helpers", () => {
  assert.equal(amountMatches(62.9, 62.9), "reais");
  assert.equal(amountMatches(6290, 62.9), "centavos");
  assert.equal(amountMatches(6291, 62.9), null);
  assert.deepEqual(
    findTotals({ total: 10, items: [{ total: 3 }], summary: { totalValue: { value: 10 } } }).map((t) => t.path),
    ["total", "summary.totalValue"]
  );
  assert.equal(extractItems({ bag: { items: [{ name: "X", quantity: 1 }] } })?.[0].name, "X");
  assert.equal(extractItems({ foo: 1 }), undefined);
});

test("iFood's wrapped reply { cartResponse, signature }: cart is found and cartRequest is the cart itself", () => {
  const wrapped = { cartResponse: cartResponse(), signature: "sig-from-ifood" };
  const g = setup(wrapped);
  const a = g.requestApproval(USER, { cartId: "cart-1", checkoutPayload: payload(), expectedItems, expectedTotal: 62.9 });
  assert.equal(a.status, "pending");
  assert.equal(a.summary.itemsSource, "ifood-cart");
  assert.deepEqual(JSON.parse(a.payload.cartRequest as string), cartResponse());

  // an update in the same wrapped shape becomes the latest snapshot
  g.cartWillChange(USER, "cart-1");
  g.recordCartUpdate(USER, "cart-1", { cartResponse: cartResponse({ total: { value: 70 } }), signature: "s2" });
  assert.throws(
    () => g.requestApproval(USER, { cartId: "cart-1", checkoutPayload: payload(), expectedItems, expectedTotal: 62.9 }),
    /não é R\$/
  );
});
