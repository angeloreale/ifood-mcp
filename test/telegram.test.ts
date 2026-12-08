/**
 * Telegram approval bot against a fake Bot API server.
 */
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "http";
import type { AddressInfo } from "net";

import { CheckoutGuard } from "../src/checkout/guard.ts";
import { TelegramApprover, telegramConfigFromEnv } from "../src/checkout/telegram-approver.ts";

const FAKE_TOKEN = "123456:FAKE_fake_FAKE_fake_FAKE_fake_FAKE";
const OWNER = 1111;
const STRANGER = 2222;

/* ---------------------------- fake Bot API ---------------------------- */

type Call = { method: string; body: any };
const calls: Call[] = [];
let queue: any[] = [];
let updateId = 0;
let msgId = 100;
let api: Server;
let apiBase = "";

before(async () => {
  api = createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", () => {
      const m = /^\/bot([^/]+)\/(\w+)$/.exec(req.url ?? "");
      const body = raw ? JSON.parse(raw) : {};
      const reply = (result: unknown) => {
        res.setHeader("content-type", "application/json");
        res.end(JSON.stringify({ ok: true, result }));
      };
      if (!m || m[1] !== FAKE_TOKEN) {
        res.statusCode = 401;
        res.end(JSON.stringify({ ok: false, error_code: 401, description: "Unauthorized" }));
        return;
      }
      const method = m[2];
      if (method !== "getUpdates") calls.push({ method, body });
      if (method === "getUpdates") {
        // Like the real Bot API: an update is only dropped once a later getUpdates
        // confirms it (offset > update_id). Handing it to a poller that was stopped
        // must not lose it: on Node 20 an aborted fetch can leave its request open
        // here, and it used to swallow the next test's updates.
        const offset = Number(body.offset) || 0;
        queue = queue.filter((u) => u.update_id >= offset);
        const send = () => {
          if (res.destroyed || req.socket.destroyed) return;
          reply(queue.filter((u) => u.update_id >= offset));
        };
        if (queue.length) send();
        else setTimeout(send, 30);
      } else if (method === "sendMessage") reply({ message_id: ++msgId, chat: { id: body.chat_id, type: "private" } });
      else if (method === "getMe") reply({ id: 9, is_bot: true, username: "aprovacao_test_bot" });
      else reply(true);
    });
  });
  await new Promise<void>((r) => api.listen(0, "127.0.0.1", () => r()));
  apiBase = `http://127.0.0.1:${(api.address() as AddressInfo).port}`;
});
after(() => api.close());

function push(update: object) {
  queue.push({ update_id: ++updateId, ...update });
}
function tap(from: number, data: string, messageId: number, chatId = from) {
  push({
    callback_query: {
      id: `cq${updateId}`,
      from: { id: from, first_name: "x" },
      data,
      message: { message_id: messageId, chat: { id: chatId, type: "private" } },
    },
  });
}
const waitFor = async (cond: () => boolean, what: string) => {
  for (let i = 0; i < 100; i++) {
    if (cond()) return;
    await new Promise((r) => setTimeout(r, 20));
  }
  assert.fail(`timeout waiting for ${what}`);
};

/* ------------------------------ fixtures ------------------------------ */

function makeGuard() {
  return new CheckoutGuard({ approvalBaseUrl: "https://approve.test", pin: "fake-pin-135790" });
}
let cartN = 0;
function newApproval(g: CheckoutGuard) {
  const cartId = `cart-${++cartN}`;
  g.recordCartCreate("u", { merchant: { id: "m1", name: "Lanchonete <Teste>" }, items: [{ id: "i1", quantity: 2 }] }, {
    id: cartId,
    merchant: { id: "m1", name: "Lanchonete <Teste>" },
    items: [{ id: "l1", itemId: "i1", name: "X-Burger", quantity: 2, unitPrice: 20, totalPrice: 40 }],
    total: { value: 40 },
  });
  return g.requestApproval("u", {
    cartId,
    checkoutPayload: { paymentSources: { sources: [{ type: "CREDIT", amount: 40 }] }, signature: "s" },
    expectedItems: [{ id: "i1", quantity: 2 }],
    expectedTotal: 40,
  });
}
function start(g: CheckoutGuard, mode: "buttons" | "notify" = "buttons", ids = [OWNER]) {
  const t = new TelegramApprover(g, {
    token: FAKE_TOKEN,
    allowedUserIds: new Set(ids),
    mode,
    apiBase,
    pollTimeoutSec: 0,
    approvalUrl: (id) => `https://approve.test/checkout/approve/${id}`,
  });
  t.start();
  return t;
}
const sentFor = (id: string) =>
  calls.find((c) => c.method === "sendMessage" && JSON.stringify(c.body.reply_markup ?? {}).includes(id));

/* -------------------------------- tests -------------------------------- */

test("env parsing: token format, numeric ids, mode", () => {
  assert.equal(telegramConfigFromEnv({}), undefined);
  assert.throws(() => telegramConfigFromEnv({ TELEGRAM_APPROVAL_BOT_TOKEN: "nope" }), /bot token/);
  assert.throws(
    () => telegramConfigFromEnv({ TELEGRAM_APPROVAL_BOT_TOKEN: FAKE_TOKEN, TELEGRAM_APPROVAL_USER_IDS: "@kelvyn" }),
    /not a Telegram user id/
  );
  assert.throws(() => telegramConfigFromEnv({ TELEGRAM_APPROVAL_BOT_TOKEN: FAKE_TOKEN, TELEGRAM_APPROVAL_MODE: "auto" }));
  const c = telegramConfigFromEnv({ TELEGRAM_APPROVAL_BOT_TOKEN: FAKE_TOKEN, TELEGRAM_APPROVAL_USER_IDS: "1111, 3333" })!;
  assert.deepEqual([...c.allowedUserIds], [1111, 3333]);
  assert.equal(c.mode, "buttons");
});

test("request → owner gets a server-built summary with buttons; two taps approve", async () => {
  const g = makeGuard();
  const t = start(g);
  try {
    const a = newApproval(g);
    await waitFor(() => !!sentFor(a.id), "approval message");
    const msg = sentFor(a.id)!;
    assert.equal(msg.body.chat_id, OWNER);
    assert.match(msg.body.text, /Lanchonete &lt;Teste&gt;/); // escaped
    assert.match(msg.body.text, /2× X-Burger/);
    assert.match(msg.body.text, /Total: R\$\s?40,00/);
    assert.match(msg.body.text, /Face ID: https:\/\/approve\.test\/checkout\/approve\//);
    assert.ok(g.approvalHints.some((h) => /Telegram/.test(h)));

    const mid = msgId;
    tap(OWNER, `ok:${a.id}`, mid);
    await waitFor(() => calls.some((c) => c.method === "editMessageText" && /Confirma a compra/.test(c.body.text)), "confirm step");
    assert.equal(g.get(a.id)?.status, "pending"); // one tap is not enough

    tap(OWNER, `yes:${a.id}`, mid);
    await waitFor(() => g.get(a.id)?.status === "approved", "approval");
    assert.equal(g.get(a.id)?.decidedBy, "telegram");
    await waitFor(() => calls.some((c) => c.method === "editMessageText" && /Aprovada<\/b> pelo Telegram/.test(c.body.text)), "final edit");
  } finally {
    t.stop();
  }
});

test("taps from another user, from a group, or forged data do nothing", async () => {
  const g = makeGuard();
  const t = start(g);
  try {
    const a = newApproval(g);
    await waitFor(() => !!sentFor(a.id), "approval message");
    const mid = msgId;
    tap(STRANGER, `yes:${a.id}`, mid);
    tap(OWNER, `yes:${a.id}`, mid, -100123); // owner, but in a group chat
    tap(OWNER, `yes:${a.id}x`, mid);
    tap(OWNER, `approve-all`, mid);
    await waitFor(() => calls.filter((c) => c.method === "answerCallbackQuery").length >= 4, "answers");
    assert.equal(g.get(a.id)?.status, "pending");
  } finally {
    t.stop();
  }
});

test("reject button rejects; approving later is refused", async () => {
  const g = makeGuard();
  const t = start(g);
  try {
    const a = newApproval(g);
    await waitFor(() => !!sentFor(a.id), "approval message");
    tap(OWNER, `no:${a.id}`, msgId);
    await waitFor(() => g.get(a.id)?.status === "rejected", "rejection");
    tap(OWNER, `yes:${a.id}`, msgId);
    await new Promise((r) => setTimeout(r, 150));
    assert.equal(g.get(a.id)?.status, "rejected");
  } finally {
    t.stop();
  }
});

test("notify mode: no approve button, and a forged yes is refused", async () => {
  const g = makeGuard();
  const t = start(g, "notify");
  try {
    const a = newApproval(g);
    await waitFor(() => !!sentFor(a.id), "approval message");
    const kb = JSON.stringify(sentFor(a.id)!.body.reply_markup);
    assert.doesNotMatch(kb, /"ok:/);
    assert.match(kb, /"no:/);
    tap(OWNER, `yes:${a.id}`, msgId);
    await new Promise((r) => setTimeout(r, 150));
    assert.equal(g.get(a.id)?.status, "pending");
  } finally {
    t.stop();
  }
});

test("approved on the web page → Telegram message is updated", async () => {
  const g = makeGuard();
  const t = start(g);
  try {
    const a = newApproval(g);
    await waitFor(() => !!sentFor(a.id), "approval message");
    assert.equal(g.approveVerified(a.id, "passkey"), null);
    await waitFor(() => calls.some((c) => c.method === "editMessageText" && /Aprovada<\/b> com Face ID/.test(c.body.text)), "edit");
  } finally {
    t.stop();
  }
});

test("setup mode: with no allowed ids, the bot tells you your id and approves nothing", async () => {
  const g = makeGuard();
  const t = start(g, "buttons", []);
  try {
    push({ message: { message_id: 1, chat: { id: 5555, type: "private" }, from: { id: 5555, first_name: "x" }, text: "/start" } });
    await waitFor(() => calls.some((c) => c.method === "sendMessage" && /TELEGRAM_APPROVAL_USER_IDS=5555/.test(c.body.text)), "id reply");
    const before = calls.length;
    newApproval(g);
    await new Promise((r) => setTimeout(r, 100));
    assert.equal(calls.slice(before).filter((c) => c.method === "sendMessage").length, 0);
  } finally {
    t.stop();
  }
});
