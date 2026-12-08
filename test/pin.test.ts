import { test } from "node:test";
import assert from "node:assert/strict";

import { hashPin, pinVerifierFromEnv, verifierFromHash } from "../src/checkout/pin.ts";
import { CheckoutGuard } from "../src/checkout/guard.ts";

const FAKE_PIN = "fake-pin-000111";

test("hashPin → verifier accepts the PIN and nothing else", () => {
  const h = hashPin(FAKE_PIN);
  assert.match(h, /^scrypt\$15\$8\$1\$[A-Za-z0-9_-]+\$[A-Za-z0-9_-]+$/);
  assert.ok(!h.includes(FAKE_PIN));
  const v = verifierFromHash(h);
  assert.equal(v(FAKE_PIN), true);
  assert.equal(v("fake-pin-000112"), false);
  assert.equal(v(""), false);
  assert.equal(v("x".repeat(500)), false);
});

test("same PIN hashes differently each time (salted)", () => {
  assert.notEqual(hashPin(FAKE_PIN), hashPin(FAKE_PIN));
});

test("short PIN, malformed or weak hash are refused at startup", () => {
  assert.throws(() => hashPin("12345"));
  assert.throws(() => verifierFromHash("sha256$abc"));
  assert.throws(() => verifierFromHash(hashPin(FAKE_PIN).replace(/^scrypt\$15/, "scrypt$10")), /weak/);
});

test("env: hash wins over plain PIN; nothing set = disabled", () => {
  const h = hashPin(FAKE_PIN);
  const v = pinVerifierFromEnv({ CHECKOUT_APPROVAL_PIN_HASH: h, CHECKOUT_APPROVAL_PIN: "other-pin-999" });
  assert.equal(v?.(FAKE_PIN), true);
  assert.equal(v?.("other-pin-999"), false);
  assert.equal(pinVerifierFromEnv({}), undefined);
  assert.equal(pinVerifierFromEnv({ CHECKOUT_APPROVAL_PIN: FAKE_PIN })?.(FAKE_PIN), true);
});

test("guard: once a passkey is required, the PIN no longer approves", () => {
  const g = new CheckoutGuard({ approvalBaseUrl: "https://x", pinVerifier: verifierFromHash(hashPin(FAKE_PIN)) });
  g.recordCartCreate("u", { merchant: { id: "m1" }, items: [{ id: "i1", quantity: 1 }] }, {
    id: "c1",
    items: [{ id: "l1", itemId: "i1", name: "Item", quantity: 1, unitPrice: 10, totalPrice: 10 }],
    total: { value: 10 },
  });
  const mk = () =>
    g.requestApproval("u", {
      cartId: "c1",
      checkoutPayload: { paymentSources: { sources: [{ type: "CREDIT", amount: 10 }] }, signature: "s" },
      expectedItems: [{ id: "i1", quantity: 1 }],
      expectedTotal: 10,
    });

  let required = false;
  g.setPasskeyPolicy(() => required);
  assert.equal(g.pinApprovalAllowed, true);

  const a = mk();
  required = true;
  assert.equal(g.pinApprovalAllowed, false);
  assert.match(g.approve(a.id, FAKE_PIN) ?? "", /só aceita aprovação com passkey/);
  assert.equal(g.get(a.id)?.status, "pending");
  assert.equal(g.approveVerified(a.id, "passkey"), null);
  assert.equal(g.get(a.id)?.status, "approved");
  assert.match(g.approveVerified(a.id, "passkey") ?? "", /não está mais pendente/);
});

test("guard: checkOwnerPin shares the global lockout", () => {
  const g = new CheckoutGuard({ approvalBaseUrl: "https://x", pinVerifier: verifierFromHash(hashPin(FAKE_PIN)) });
  assert.equal(g.checkOwnerPin(FAKE_PIN), null);
  for (let i = 0; i < 10; i++) assert.equal(g.checkOwnerPin("wrong-pin-1"), "PIN incorreto.");
  assert.match(g.checkOwnerPin(FAKE_PIN) ?? "", /Bloqueado/);
});
