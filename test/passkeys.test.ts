/**
 * End-to-end passkey ceremonies against the real approval server, with a
 * software authenticator (P-256, "none" attestation) standing in for Face ID.
 */
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from "crypto";
import { mkdtempSync, readFileSync, rmSync, statSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";
import type { AddressInfo } from "net";
import type { Server } from "http";

const FAKE_PIN = "fake-pin-424242";
const PUBLIC_URL = "https://approve.test";
const dir = mkdtempSync(join(tmpdir(), "ifood-pk-"));
process.env.PASSKEY_STORE_PATH = join(dir, "passkeys.json");
process.env.APPROVAL_PUBLIC_URL = PUBLIC_URL;
process.env.APPROVAL_PORT = "0";
// Set everything the code reads, so dotenv (loaded by security.ts) never pulls values from a real .env.
process.env.CHECKOUT_APPROVAL_PIN = "";
process.env.CHECKOUT_APPROVAL_PIN_HASH = (await import("../src/checkout/pin.ts")).hashPin(FAKE_PIN);
process.env.TELEGRAM_APPROVAL_BOT_TOKEN = "";
process.env.CHECKOUT_MAX_TOTAL_BRL = "";

const { approvalSetupFromEnv, startApprovalServer } = await import("../src/checkout/approval-server.ts");

/* ------------------------------ tiny CBOR ------------------------------ */

function head(major: number, n: number): Buffer {
  if (n < 24) return Buffer.from([(major << 5) | n]);
  if (n < 256) return Buffer.from([(major << 5) | 24, n]);
  const b = Buffer.alloc(3);
  b[0] = (major << 5) | 25;
  b.writeUInt16BE(n, 1);
  return b;
}
function cbor(v: unknown): Buffer {
  if (typeof v === "number") return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (typeof v === "string") return Buffer.concat([head(3, Buffer.byteLength(v)), Buffer.from(v)]);
  if (Buffer.isBuffer(v)) return Buffer.concat([head(2, v.length), v]);
  if (v instanceof Map) {
    const parts = [head(5, v.size)];
    for (const [k, val] of v) parts.push(cbor(k), cbor(val));
    return Buffer.concat(parts);
  }
  throw new Error("unsupported");
}

/* ------------------------ software authenticator ------------------------ */

const sha = (b: Buffer | string) => createHash("sha256").update(b).digest();
const b64u = (b: Buffer) => b.toString("base64url");

class SoftAuthenticator {
  readonly credId = randomBytes(16);
  private key: KeyObject;
  private pub: { x: string; y: string };
  private counter = 0;
  constructor(
    private rpId: string,
    private origin: string,
    public uv = true
  ) {
    const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    this.key = privateKey;
    const jwk = publicKey.export({ format: "jwk" });
    this.pub = { x: jwk.x!, y: jwk.y! };
  }
  private flags(at: boolean) {
    return 0x01 | (this.uv ? 0x04 : 0) | (at ? 0x40 : 0);
  }
  create(opts: { challenge: string }, origin = this.origin) {
    const cose = cbor(
      new Map<number, unknown>([
        [1, 2],
        [3, -7],
        [-1, 1],
        [-2, Buffer.from(this.pub.x, "base64url")],
        [-3, Buffer.from(this.pub.y, "base64url")],
      ])
    );
    const len = Buffer.alloc(2);
    len.writeUInt16BE(this.credId.length);
    const authData = Buffer.concat([
      sha(this.rpId),
      Buffer.from([this.flags(true)]),
      Buffer.alloc(4),
      Buffer.alloc(16),
      len,
      this.credId,
      cose,
    ]);
    const clientData = Buffer.from(JSON.stringify({ type: "webauthn.create", challenge: opts.challenge, origin }));
    const att = cbor(new Map<string, unknown>([["fmt", "none"], ["attStmt", new Map()], ["authData", authData]]));
    return {
      id: b64u(this.credId),
      rawId: b64u(this.credId),
      type: "public-key",
      clientExtensionResults: {},
      response: { clientDataJSON: b64u(clientData), attestationObject: b64u(att), transports: ["internal"] },
    };
  }
  get(opts: { challenge: string }, origin = this.origin) {
    this.counter++;
    const c = Buffer.alloc(4);
    c.writeUInt32BE(this.counter);
    const authData = Buffer.concat([sha(this.rpId), Buffer.from([this.flags(false)]), c]);
    const clientData = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge: opts.challenge, origin }));
    const signature = sign("sha256", Buffer.concat([authData, sha(clientData)]), this.key);
    return {
      id: b64u(this.credId),
      rawId: b64u(this.credId),
      type: "public-key",
      clientExtensionResults: {},
      response: { clientDataJSON: b64u(clientData), authenticatorData: b64u(authData), signature: b64u(signature) },
    };
  }
}

/* -------------------------------- harness -------------------------------- */

const setup = approvalSetupFromEnv("http://127.0.0.1:0");
let server: Server;
let base = "";

before(async () => {
  server = startApprovalServer(setup);
  await new Promise<void>((r) => server.once("listening", () => r()));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
after(() => {
  server.close();
  rmSync(dir, { recursive: true, force: true });
});

async function postJson(path: string, body: unknown = {}, headers: Record<string, string> = {}) {
  const r = await fetch(base + path, {
    method: "POST",
    headers: { "content-type": "application/json", "sec-fetch-site": "same-origin", ...headers },
    body: JSON.stringify(body),
  });
  return { status: r.status, body: (await r.json().catch(() => ({}))) as Record<string, any> };
}
async function postForm(path: string, fields: Record<string, string>) {
  const r = await fetch(base + path, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", "sec-fetch-site": "same-origin" },
    body: new URLSearchParams(fields).toString(),
  });
  return { status: r.status, text: await r.text() };
}

let cartN = 0;
function newApproval() {
  const g = setup.guard;
  const cartId = `cart-${++cartN}`;
  g.recordCartCreate("u", { merchant: { id: "m1" }, items: [{ id: "i1", quantity: 1 }] }, {
    id: cartId,
    items: [{ id: "l1", itemId: "i1", name: "Item", quantity: 1, unitPrice: 10, totalPrice: 10 }],
    total: { value: 10 },
  });
  return g.requestApproval("u", {
    cartId,
    checkoutPayload: { paymentSources: { sources: [{ type: "CREDIT", amount: 10 }] }, signature: "s" },
    expectedItems: [{ id: "i1", quantity: 1 }],
    expectedTotal: 10,
  });
}

async function enrollWithTicket(auth: SoftAuthenticator, ticket: string) {
  const o = await postJson("/checkout/passkeys/register/options", { ticket });
  assert.equal(o.status, 200, JSON.stringify(o.body));
  assert.equal(o.body.authenticatorSelection.userVerification, "required");
  return postJson("/checkout/passkeys/register/verify", { ticket, response: auth.create(o.body as any) });
}

function ticketFromHtml(html: string): string {
  const m = /data-ticket="([A-Za-z0-9_-]+)"/.exec(html);
  assert.ok(m, "ticket not found in page");
  return m[1];
}

/* --------------------------------- tests --------------------------------- */

const phone = new SoftAuthenticator("approve.test", PUBLIC_URL);

test("links point to APPROVAL_PUBLIC_URL; host header is checked", async () => {
  assert.equal(setup.separate, true);
  assert.match(setup.guard.approvalUrl("ab"), /^https:\/\/approve\.test\/checkout\/approve\/ab$/);
  // fetch() won't send a custom Host header; use node:http for the DNS-rebinding check
  const { request } = await import("http");
  const status = await new Promise<number>((resolve, reject) => {
    const req = request(`${base}/checkout/passkeys`, { headers: { host: "evil.example" } }, (res) => {
      res.resume();
      resolve(res.statusCode ?? 0);
    });
    req.on("error", reject);
    req.end();
  });
  assert.equal(status, 421);
  const mcp = await fetch(`${base}/mcp`);
  assert.equal(mcp.status, 404); // only approval pages on this listener
});

test("cross-site POSTs are refused", async () => {
  const r = await postJson("/checkout/passkeys/register/options", { ticket: "x" }, { "sec-fetch-site": "cross-site" });
  assert.equal(r.status, 403);
});

test("before any passkey: PIN approves; wrong PIN cannot unlock enrollment", async () => {
  const a = newApproval();
  const page = await (await fetch(`${base}/checkout/approve/${a.id}`)).text();
  assert.match(page, /name="pin"/);
  const bad = await postForm("/checkout/passkeys/pin", { pin: "wrong-pin-0" });
  assert.equal(bad.status, 400);
  assert.doesNotMatch(bad.text, /data-ticket="/);
});

test("register first passkey with PIN; a ticket works only once", async () => {
  const unlocked = await postForm("/checkout/passkeys/pin", { pin: FAKE_PIN });
  assert.equal(unlocked.status, 200);
  const ticket = ticketFromHtml(unlocked.text);
  const r = await enrollWithTicket(phone, ticket);
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(setup.passkeys!.required, true);

  const again = await postJson("/checkout/passkeys/register/options", { ticket });
  assert.equal(again.status, 400);

  const file = process.env.PASSKEY_STORE_PATH!;
  assert.equal(statSync(file).mode & 0o777, 0o600);
  assert.equal(JSON.parse(readFileSync(file, "utf8")).passkeys.length, 1);
});

test("after a passkey exists: the PIN neither approves nor enrolls", async () => {
  const a = newApproval();
  const page = await (await fetch(`${base}/checkout/approve/${a.id}`)).text();
  assert.doesNotMatch(page, /name="pin"/);
  assert.match(page, /data-mode="approve"/);
  const viaPin = await postForm(`/checkout/approve/${a.id}`, { pin: FAKE_PIN });
  assert.equal(viaPin.status, 400);
  assert.equal(setup.guard.get(a.id)?.status, "pending");
  const enroll = await postForm("/checkout/passkeys/pin", { pin: FAKE_PIN });
  assert.equal(enroll.status, 403);
});

test("passkey approves exactly the approval its challenge was issued for", async () => {
  const a = newApproval();
  const b = newApproval();
  const o = await postJson(`/checkout/approve/${a.id}/passkey/options`);
  assert.equal(o.status, 200);
  assert.equal(o.body.userVerification, "required");
  // replaying A's assertion against B fails (B has no challenge / a different one)
  const crossed = await postJson(`/checkout/approve/${b.id}/passkey/verify`, { response: phone.get(o.body as any) });
  assert.equal(crossed.status, 400);
  assert.equal(setup.guard.get(b.id)?.status, "pending");

  const ok = await postJson(`/checkout/approve/${a.id}/passkey/verify`, { response: phone.get(o.body as any) });
  assert.equal(ok.status, 200, JSON.stringify(ok.body));
  assert.equal(setup.guard.get(a.id)?.status, "approved");

  // the challenge was single-use
  const replay = await postJson(`/checkout/approve/${a.id}/passkey/verify`, { response: phone.get(o.body as any) });
  assert.notEqual(replay.status, 200);
});

test("assertions without user verification, from another origin or an unknown key are refused", async () => {
  const cases: [string, (c: { challenge: string }) => unknown][] = [
    ["no UV", (c) => {
      phone.uv = false; // registered key, but no Face ID
      const r = phone.get(c);
      phone.uv = true;
      return r;
    }],
    ["wrong origin", (c) => phone.get(c, "https://evil.example")],
    ["unknown key", (c) => new SoftAuthenticator("approve.test", PUBLIC_URL).get(c)],
  ];
  for (const [name, make] of cases) {
    const a = newApproval();
    const o = await postJson(`/checkout/approve/${a.id}/passkey/options`);
    const r = await postJson(`/checkout/approve/${a.id}/passkey/verify`, { response: make(o.body as any) });
    assert.equal(r.status, 400, name);
    assert.equal(setup.guard.get(a.id)?.status, "pending", name);
  }
});

test("adding a second device needs an existing passkey", async () => {
  const laptop = new SoftAuthenticator("approve.test", PUBLIC_URL);
  const o = await postJson("/checkout/passkeys/unlock/options");
  assert.equal(o.status, 200);
  // an unregistered key cannot unlock
  const denied = await postJson("/checkout/passkeys/unlock/verify", { response: laptop.get(o.body as any) });
  assert.equal(denied.status, 400);

  const o2 = await postJson("/checkout/passkeys/unlock/options");
  const t = await postJson("/checkout/passkeys/unlock/verify", { response: phone.get(o2.body as any) });
  assert.equal(t.status, 200, JSON.stringify(t.body));
  const r = await enrollWithTicket(laptop, t.body.ticket);
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(setup.passkeys!.list().length, 2);
});

test("a corrupted passkey file stops startup instead of falling back to PIN", async () => {
  const { PasskeyStore } = await import("../src/checkout/passkeys.ts");
  const bad = join(dir, "bad.json");
  (await import("fs")).writeFileSync(bad, "{not json");
  assert.throws(() => new PasskeyStore(bad), /unreadable/);
});
