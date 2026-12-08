import { test } from "node:test";
import assert from "node:assert/strict";

import { compactPaymentMethods } from "../src/payment-methods.ts";

/** Shaped like iFood's reply: each entry carries a big token_configuration blob. */
const bulky = { publicKey: "x".repeat(2500), rules: Array.from({ length: 20 }, (_, i) => ({ i, v: "y".repeat(50) })) };
const entry = (id: string, name: string, method: string, brand: string, extra: Record<string, unknown> = {}) => ({
  id,
  name,
  type: { name: "ONLINE", description: "Pagamento pelo app" },
  method: { name: method, description: method },
  liability: "IFOOD",
  brand: { id: "b-" + id, name: brand, description: brand },
  additional_data: { foo: [{ minimum_version: "9.201.0", name: "ios" }] },
  required_cvv: false,
  installment: { enabled: method === "CREDIT", max_installments: method === "CREDIT" ? 12 : 1 },
  token_configuration: bulky,
  ...extra,
});
const list = [
  entry("11111111-0000-4000-8000-000000000001", "Movile Pay", "DIGITAL_WALLET", "MOVILE_PAY"),
  ...Array.from({ length: 15 }, (_, i) => entry(`22222222-0000-4000-8000-${String(i).padStart(12, "0")}`, `Voucher ${i}`, "OTHER_VOUCHER", "V" + i)),
  entry("75354fd8-0000-4000-8000-00000000c0de", "Pix", "PIX", "PIX"),
  entry("33333333-0000-4000-8000-000000000003", "VISA", "CREDIT", "VISA", { card: { last_four_digits: "4242" } }),
];

test("payment methods: drops token_configuration, keeps what's needed to choose", () => {
  const raw = JSON.stringify(list).length;
  const out = compactPaymentMethods(list) as any;
  const size = JSON.stringify(out).length;
  assert.ok(raw > 50_000 && size < raw / 10, `compact ${size} vs raw ${raw}`);
  assert.equal(out.count, list.length);
  const pix = out.paymentMethods.find((m: any) => m.method === "PIX");
  assert.deepEqual(pix, { id: "75354fd8-0000-4000-8000-00000000c0de", name: "Pix", method: "PIX", type: "ONLINE", brand: "PIX", liability: "IFOOD" });
  const visa = out.paymentMethods.find((m: any) => m.brand === "VISA");
  assert.equal(visa.installments, 12);
  assert.deepEqual(visa.card, { card: { last_four_digits: "4242" } });
  assert.ok(!JSON.stringify(out).includes("publicKey"));
});

test("payment methods: filter by method, brand or name, case-insensitive", () => {
  const pix = compactPaymentMethods(list, "pix") as any;
  assert.equal(pix.count, 1);
  assert.equal(pix.totalBeforeFilter, list.length);
  assert.equal(pix.paymentMethods[0].id, "75354fd8-0000-4000-8000-00000000c0de");
  assert.equal((compactPaymentMethods(list, "CREDIT") as any).count, 1);
  assert.equal((compactPaymentMethods(list, "nada-disso") as any).count, 0);
});

test("payment methods: list wrapped in an object is found; unknown shapes pass through", () => {
  assert.equal((compactPaymentMethods({ paymentMethods: list }) as any).count, list.length);
  const odd = { message: "something else" };
  assert.deepEqual(compactPaymentMethods(odd), odd);
});
