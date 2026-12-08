/**
 * End-to-end tool tests with iFood stubbed out (no network).
 */
import { test, before } from "node:test";
import assert from "node:assert/strict";
import type { AddressInfo } from "node:net";
import { mkdtempSync, statSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

process.env.CHECKOUT_APPROVAL_PIN = "482913";

const { executeTool, toolDefinitions } = await import("../src/index.ts");
const { ifoodHttp, safePathSegment, redactSecrets } = await import("../src/security/net.ts");
const { CheckoutGuard } = await import("../src/checkout/guard.ts");
const { createApprovalRouter } = await import("../src/checkout/approval-router.ts");
const { isRedirectUriAllowed } = await import("../src/http/security.ts");
const { EncryptedJsonFile } = await import("../src/security/secure-file.ts");
const express = (await import("express")).default;

type Call = { method?: string; url?: string; data?: unknown; headers?: Record<string, string>; params?: Record<string, string> };
const calls: Call[] = [];
let nextResponse: (c: Call) => { status: number; data: unknown } = () => ({ status: 200, data: {} });

before(() => {
  (ifoodHttp as unknown as { request: (c: Call) => Promise<unknown> }).request = async (c: Call) => {
    calls.push(c);
    return nextResponse(c);
  };
});

const fakeJwt = (exp: number) =>
  `eyJhbGciOiJub25lIn0.${Buffer.from(JSON.stringify({ sub: "acc-1", exp })).toString("base64url")}.sig`;
const provider = {
  async getValidToken() {
    return { token: fakeJwt(Math.floor(Date.now() / 1000) + 3600), accountId: "acc-1" };
  },
};
const def = (name: string) => toolDefinitions.find((d) => d.name === name)!;
const text = (r: { content: unknown[] }) => (r.content[0] as { text: string }).text;

test("path injection is rejected before any request", async () => {
  calls.length = 0;
  for (const bad of ["../../v1/customers/me", "abc/def", "a?b=1", "%2e%2e", ""]) {
    const r = await executeTool(def("ifood_order_detail"), { orderId: bad }, provider);
    assert.equal(r.isError, true, bad);
  }
  assert.equal(calls.length, 0);
  assert.equal(safePathSegment("id", "8f1c2d3e-aaaa-bbbb-cccc-1234567890ab"), "8f1c2d3e-aaaa-bbbb-cccc-1234567890ab");
});

test("secrets are redacted from tool output", async () => {
  nextResponse = () => ({ status: 200, data: { name: "Ana", access_token: "x", nested: { refreshToken: "y" } } });
  const r = await executeTool(def("ifood_customer_me"), {}, provider);
  const out = JSON.parse(text(r));
  assert.equal(out.name, "Ana");
  assert.equal(out.access_token, "[REDACTED]");
  assert.equal(out.nested.refreshToken, "[REDACTED]");
  assert.deepEqual(redactSecrets({ signature: "keep" }), { signature: "keep" });
});

test("active orders asks iFood for ONGOING", async () => {
  calls.length = 0;
  nextResponse = () => ({ status: 200, data: [] });
  await executeTool(def("ifood_active_orders"), {}, provider);
  assert.equal(calls[0].params?.status, "ONGOING");
});

test("checkout without approval never reaches iFood", async () => {
  calls.length = 0;
  const guard = new CheckoutGuard({ approvalBaseUrl: "http://127.0.0.1:1", pin: "482913" });
  const ctx = { userKey: "u", guard };
  let r = await executeTool(def("ifood_checkout"), { approvalId: "deadbeef" }, provider, ctx);
  assert.equal(r.isError, true);
  r = await executeTool(def("ifood_checkout"), { cartId: "c", checkoutPayload: {} }, provider, ctx);
  assert.equal(r.isError, true);
  r = await executeTool(def("ifood_checkout"), { approvalId: "x" }, provider); // no guard at all
  assert.equal(r.isError, true);
  assert.equal(calls.length, 0);
});

test("full flow: create cart → approval → human approves → checkout sends frozen payload once", async () => {
  const guard = new CheckoutGuard({ approvalBaseUrl: "http://127.0.0.1:1", pin: "482913" });
  const ctx = { userKey: "u", guard };
  const cart = {
    id: "cart-9",
    merchant: { id: "m1", name: "Pizza <b>Bella</b>" },
    items: [{ itemId: "p1", name: "<script>alert(1)</script>", quantity: 1, totalPrice: 40 }],
    total: 45,
  };
  nextResponse = () => ({ status: 200, data: cart });
  await executeTool(
    def("ifood_cart_create"),
    { merchant: { id: "m1" }, items: [{ id: "p1", quantity: 1 }] },
    provider,
    ctx
  );

  const req = await executeTool(
    def("ifood_checkout_request_approval"),
    {
      cartId: "cart-9",
      expectedItems: [{ id: "p1", quantity: 1, name: "Pizza" }],
      expectedTotal: 45,
      checkoutPayload: { paymentSources: { sources: [{ type: "PIX", amount: 45 }] }, signature: "s" },
    },
    provider,
    ctx
  );
  assert.equal(req.isError, undefined, text(req));
  const { approvalId, approvalUrl } = JSON.parse(text(req));
  assert.ok(approvalUrl.endsWith(`/checkout/approve/${approvalId}`));

  // The bot tries to pay before the human approves.
  calls.length = 0;
  let r = await executeTool(def("ifood_checkout"), { approvalId }, provider, ctx);
  assert.equal(r.isError, true);
  assert.equal(calls.length, 0);

  // Human approves through the real approval page.
  const app = express();
  app.use(createApprovalRouter(guard));
  const srv = app.listen(0, "127.0.0.1");
  await new Promise((res) => srv.once("listening", res));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  try {
    const page = await (await fetch(`${base}/checkout/approve/${approvalId}`)).text();
    assert.ok(page.includes("R$"), "shows total");
    assert.ok(!page.includes("<script>alert(1)</script>"), "item name is escaped");
    assert.ok(page.includes("&lt;script&gt;alert(1)&lt;/script&gt;"));

    const wrong = await fetch(`${base}/checkout/approve/${approvalId}`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: "pin=000000",
    });
    assert.equal(wrong.status, 400);
    const ok = await fetch(`${base}/checkout/approve/${approvalId}`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: "pin=482913",
    });
    assert.equal(ok.status, 200);
  } finally {
    srv.close();
  }

  const status = JSON.parse(text(await executeTool(def("ifood_checkout_status"), { approvalId }, provider, ctx)));
  assert.equal(status.status, "approved");

  calls.length = 0;
  nextResponse = () => ({ status: 200, data: { orderId: "o-1" } });
  r = await executeTool(def("ifood_checkout"), { approvalId }, provider, ctx);
  assert.equal(r.isError, undefined, text(r));
  assert.equal(calls.length, 1);
  assert.match(calls[0].url!, /^https:\/\/wsloja\.ifood\.com\.br\/ifood-ws-v3\/v1\/carts\/cart-9\/checkout$/);
  const sent = calls[0].data as Record<string, unknown>;
  assert.equal(sent.signature, "s");
  assert.deepEqual(JSON.parse(sent.cartRequest as string), cart);

  // Replay is refused.
  calls.length = 0;
  r = await executeTool(def("ifood_checkout"), { approvalId }, provider, ctx);
  assert.equal(r.isError, true);
  assert.equal(calls.length, 0);
});

test("set_payment_method after approval voids it", async () => {
  const guard = new CheckoutGuard({ approvalBaseUrl: "x", pin: "482913" });
  const ctx = { userKey: "u", guard };
  nextResponse = () => ({ status: 200, data: { id: "cart-7", items: [{ itemId: "a", quantity: 1 }], total: 10 } });
  await executeTool(def("ifood_cart_create"), { merchant: { id: "m" }, items: [{ id: "a", quantity: 1 }] }, provider, ctx);
  const a = guard.requestApproval("u", {
    cartId: "cart-7",
    checkoutPayload: {},
    expectedItems: [{ id: "a", quantity: 1 }],
    expectedTotal: 10,
  });
  assert.equal(guard.approve(a.id, "482913"), null);
  await executeTool(def("ifood_cart_set_payment_method"), { cartId: "cart-7", paymentMethods: ["x"] }, provider, ctx);
  const r = await executeTool(def("ifood_checkout"), { approvalId: a.id }, provider, ctx);
  assert.equal(r.isError, true);
  assert.match(text(r), /invalidated/);
});

test("redirect URI policy", () => {
  assert.equal(isRedirectUriAllowed("http://localhost:54321/callback"), true);
  assert.equal(isRedirectUriAllowed("http://127.0.0.1:8080/cb"), true);
  assert.equal(isRedirectUriAllowed("https://claude.ai/api/mcp/auth_callback"), true);
  assert.equal(isRedirectUriAllowed("https://evil.example/cb"), false);
  assert.equal(isRedirectUriAllowed("http://claude.ai/cb"), false);
  assert.equal(isRedirectUriAllowed("cursor://anysphere/cb"), false);
  assert.equal(isRedirectUriAllowed("javascript:alert(1)"), false);
});

test("encrypted token file: 0600, not plaintext, wrong key ignored", async () => {
  const dir = mkdtempSync(join(tmpdir(), "ifood-mcp-test-"));
  const path = join(dir, "sub", "tokens.enc");
  const key = "k".repeat(40);
  const f = new EncryptedJsonFile<{ accessToken: string }>(path, key);
  await f.write({ accessToken: "super-secret-token" });
  assert.equal(statSync(path).mode & 0o777, 0o600);
  assert.equal(statSync(join(dir, "sub")).mode & 0o777, 0o700);
  assert.ok(!readFileSync(path, "utf8").includes("super-secret-token"));
  assert.deepEqual(await f.read(), { accessToken: "super-secret-token" });
  assert.equal(await new EncryptedJsonFile(path, "x".repeat(40)).read(), null);
  assert.throws(() => new EncryptedJsonFile(path, "short"));
  rmSync(dir, { recursive: true, force: true });
});

test("set_payment_method: sent like the website, PUT /v2/carts/{id}/paymentMethod with [{ id }]", async () => {
  calls.length = 0;
  nextResponse = () => ({ status: 200, data: { cartResponse: { id: "cart-9" }, signature: "s" } });
  const r = await executeTool(
    def("ifood_cart_set_payment_method"),
    { cartId: "cart-9", paymentMethods: ["75354fd8-0000-4000-8000-00000000c0de"] },
    provider
  );
  assert.equal(r.isError, undefined);
  assert.equal(calls.length, 1);
  assert.match(calls[0].url ?? "", /\/v2\/carts\/cart-9\/paymentMethod$/);
  assert.equal(calls[0].method, "put");
  assert.deepEqual(calls[0].data, [{ id: "75354fd8-0000-4000-8000-00000000c0de" }]);

  // objects are accepted too; junk is refused before any request
  calls.length = 0;
  await executeTool(def("ifood_cart_set_payment_method"), { cartId: "cart-9", paymentMethods: [{ id: "abcdef12-3456" }] }, provider);
  assert.deepEqual(calls[0].data, [{ id: "abcdef12-3456" }]);
  calls.length = 0;
  const bad = await executeTool(def("ifood_cart_set_payment_method"), { cartId: "cart-9", paymentMethods: ["../x"] }, provider);
  assert.equal(bad.isError, true);
  assert.equal(calls.length, 0);
});

test("request_approval tells the bot the real way to approve: no PIN talk once Face ID is registered", async () => {
  const guard = new CheckoutGuard({ approvalBaseUrl: "x", pin: "482913" });
  const ctx = { userKey: "u", guard };
  nextResponse = () => ({ status: 200, data: { cartResponse: { id: "cart-8", items: [{ itemId: "a", quantity: 1 }], total: 10 }, signature: "s" } });
  await executeTool(def("ifood_cart_create"), { merchant: { id: "m" }, items: [{ id: "a", quantity: 1 }] }, provider, ctx);
  const ask = () =>
    executeTool(
      def("ifood_checkout_request_approval"),
      { cartId: "cart-8", checkoutPayload: {}, expectedItems: [{ id: "a", quantity: 1 }], expectedTotal: 10 },
      provider,
      ctx
    );
  assert.match(JSON.parse(text(await ask())).nextSteps, /com o PIN/);
  guard.setPasskeyPolicy(() => true);
  const steps = JSON.parse(text(await ask())).nextSteps as string;
  assert.match(steps, /Face ID/);
  assert.match(steps, /Não fale em PIN/);
});
