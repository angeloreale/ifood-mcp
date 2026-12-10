/**
 * stdio mode with IFOOD_TRANSPORT=browser: the login follows the iFood website in
 * Chrome, like HTTP mode, and the refresh token is never spent. Everything here
 * uses fake tokens and a fake browser.
 */
const OWNER = "0f0f0f0f-1111-4222-8333-444444444444";
const STRANGER = "9a9a9a9a-5555-4666-8777-888888888888";

import { test, beforeEach, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const dir = mkdtempSync(join(tmpdir(), "ifood-stdio-"));
process.env.IFOOD_TRANSPORT = "browser";
process.env.IFOOD_TOKEN_FILE = join(dir, "tokens.enc");
// The live stdio .env sets IFOOD_ACCOUNT_ID but not ALLOWED_IFOOD_ACCOUNT_IDS.
delete process.env.ALLOWED_IFOOD_ACCOUNT_IDS;
for (const k of ["IFOOD_ACCESS_TOKEN", "IFOOD_REFRESH_TOKEN", "IFOOD_TOKEN_ENCRYPTION_KEY", "IFOOD_DEVICE_ID", "IFOOD_SESSION_ID"]) {
  delete process.env[k];
}

const { EnvTokenProvider, setStdioCookieSourceForTests, executeTool, toolDefinitions } = await import("../src/index.ts");
const { REFRESH_URL } = await import("../src/security/net.ts");
const { setSharedBrowserTransport } = await import("../src/security/browser-transport.ts");
const { readBrowserSession } = await import("../src/security/browser-session.ts");
const { ALLOWED_ACCOUNT_IDS } = await import("../src/http/security.ts");
const { EncryptedJsonFile } = await import("../src/security/secure-file.ts");

/* ------------------------------- fakes ------------------------------- */

const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString("base64url");
const nowSec = () => Math.floor(Date.now() / 1000);
/** A fake JWT (never a real token): header.payload.signature. */
const jwt = (sub: string, expIn: number, tag = "x") => `${b64({ alg: "none" })}.${b64({ sub, exp: nowSec() + expIn, tag })}.c2ln`;
const tagOf = (t: string | null) => JSON.parse(Buffer.from((t ?? "").split(".")[1], "base64url").toString()).tag;

type Jar = { name: string; value: string }[];
function jar(sub: string, expIn = 7200, tag = "x", ids = { device: "dev-1234-5678", session: "ses-1234-5678" }): Jar {
  return [
    { name: "aAccessToken", value: jwt(sub, expIn, tag) },
    { name: "aRefreshToken", value: jwt(sub, 15_000_000, "r" + tag) },
    { name: "aAccountId", value: sub },
    { name: "aDeviceId", value: ids.device },
    { name: "aSessionId", value: ids.session },
  ];
}

/** Fake Chrome: `pages[0]` before a reload, `pages[1]` after it. */
function fakeChrome(pages: (Jar | Error)[]) {
  const calls: { reload: boolean }[] = [];
  let i = 0;
  return {
    calls,
    async readIfoodCookies(o: { reload: boolean }) {
      calls.push(o);
      if (o.reload) i = Math.min(i + 1, pages.length - 1);
      const p = pages[i];
      if (p instanceof Error) throw p;
      return p;
    },
  };
}

/** iFood API through the (fake) browser transport: every request, and what the refresh endpoint answers. */
type Call = { url: string; headers: Record<string, string> };
const calls: Call[] = [];
const refreshCalls = () => calls.filter((c) => c.url === REFRESH_URL).length;
const json = (o: object) => ({ status: 200, statusText: "", headers: { "content-type": "application/json" }, body: JSON.stringify(o) });

setSharedBrowserTransport({
  async fetch(r: Call) {
    calls.push(r);
    if (r.url === REFRESH_URL) return json({ accessToken: jwt(OWNER, 7200, "refreshed"), refreshToken: "rot" });
    return json({ id: "me" });
  },
  async close() {},
});

beforeEach(() => {
  calls.length = 0;
  process.env.IFOOD_ACCOUNT_ID = OWNER;
  delete process.env.IFOOD_ACCESS_TOKEN;
  delete process.env.IFOOD_REFRESH_TOKEN;
  delete process.env.IFOOD_TOKEN_ENCRYPTION_KEY;
  rmSync(process.env.IFOOD_TOKEN_FILE!, { force: true });
  setStdioCookieSourceForTests(undefined);
});

after(() => {
  setStdioCookieSourceForTests(undefined);
  rmSync(dir, { recursive: true, force: true });
});

/** Runs `fn` with the clock moved forward. */
async function later<T>(ms: number, fn: () => Promise<T>): Promise<T> {
  const real = Date.now;
  Date.now = () => real() + ms;
  try {
    return await fn();
  } finally {
    Date.now = real;
  }
}

/* ------------------------------ browser mode ------------------------------ */

test("stdio browser mode: expired access token is renewed from Chrome, refresh token never spent", async () => {
  process.env.IFOOD_ACCESS_TOKEN = jwt(OWNER, -60, "old");
  process.env.IFOOD_REFRESH_TOKEN = "fake-refresh";
  const chrome = fakeChrome([jar(OWNER, 7200, "fresh")]);
  setStdioCookieSourceForTests(() => chrome);
  const t = await new EnvTokenProvider().getValidToken();
  assert.equal(t.error, undefined);
  assert.equal(tagOf(t.token), "fresh");
  assert.equal(t.accountId, OWNER);
  assert.equal(t.deviceId, "dev-1234-5678");
  assert.equal(t.sessionId, "ses-1234-5678");
  assert.equal(refreshCalls(), 0, "must not call iFood's refresh endpoint");
});

test("stdio browser mode: re-reads Chrome once a minute while the token is valid, and follows the page's ids", async () => {
  process.env.IFOOD_ACCESS_TOKEN = jwt(OWNER, 3600, "env");
  const pages = [jar(OWNER, 7200, "a")];
  const chrome = fakeChrome(pages);
  setStdioCookieSourceForTests(() => chrome);
  const p = new EnvTokenProvider();

  // First call: still valid, but read anyway so requests carry the page's own ids.
  const t1 = await p.getValidToken();
  assert.equal(tagOf(t1.token), "a");
  assert.equal(t1.deviceId, "dev-1234-5678");
  assert.equal(chrome.calls.length, 1);

  // Within the minute: Chrome is left alone.
  await p.getValidToken();
  assert.equal(chrome.calls.length, 1);

  // Chrome logged in again (other device/session): picked up on the next sync.
  pages[0] = jar(OWNER, 7200, "b", { device: "dev-new-00000", session: "ses-new-00000" });
  const t2 = await later(61_000, () => p.getValidToken());
  assert.equal(chrome.calls.length, 2);
  assert.equal(tagOf(t2.token), "b");
  assert.equal(t2.deviceId, "dev-new-00000");
  assert.equal(t2.sessionId, "ses-new-00000");
  assert.equal(refreshCalls(), 0);
});

test("stdio browser mode: requests carry the page's token, device and session ids", async () => {
  process.env.IFOOD_DEVICE_ID = "env-device-id";
  process.env.IFOOD_SESSION_ID = "env-session-id";
  try {
    setStdioCookieSourceForTests(() => fakeChrome([jar(OWNER, 7200, "page")]));
    const def = toolDefinitions.find((d) => d.name === "ifood_customer_me")!;
    const r = await executeTool(def, {}, new EnvTokenProvider());
    assert.equal(r.isError, undefined);
    const h = calls.at(-1)!.headers;
    assert.equal(tagOf(h.authorization.replace(/^Bearer /, "")), "page");
    assert.equal(h["x-ifood-device-id"], "dev-1234-5678");
    assert.equal(h["x-ifood-session-id"], "ses-1234-5678");
  } finally {
    delete process.env.IFOOD_DEVICE_ID;
    delete process.env.IFOOD_SESSION_ID;
  }
});

test("stdio browser mode: concurrent tool calls read Chrome only once", async () => {
  const chrome = fakeChrome([jar(OWNER)]);
  setStdioCookieSourceForTests(() => chrome);
  const p = new EnvTokenProvider();
  const [a, b] = await Promise.all([p.getValidToken(), p.getValidToken()]);
  assert.equal(chrome.calls.length, 1);
  assert.equal(a.token, b.token);
  assert.ok(a.token);
});

test("stdio browser mode: Chrome unreachable → readable error, or the still-valid saved token", async () => {
  setStdioCookieSourceForTests(() => fakeChrome([new Error("connect ECONNREFUSED 127.0.0.1:9222")]));
  process.env.IFOOD_ACCESS_TOKEN = jwt(OWNER, -60);
  const dead = await new EnvTokenProvider().getValidToken();
  assert.equal(dead.token, null);
  assert.match(dead.error ?? "", /expirou/);
  assert.match(dead.error ?? "", /Não consegui falar com o seu Chrome/);

  delete process.env.IFOOD_ACCESS_TOKEN;
  const none = await new EnvTokenProvider().getValidToken();
  assert.equal(none.token, null);
  assert.match(none.error ?? "", /Chrome/);

  const valid = jwt(OWNER, 3600, "saved");
  process.env.IFOOD_ACCESS_TOKEN = valid;
  const ok = await new EnvTokenProvider().getValidToken();
  assert.equal(ok.token, valid);
  assert.equal(ok.error, undefined);
  assert.equal(refreshCalls(), 0);
});

test("stdio browser mode: Chrome logged into another account is refused", async () => {
  process.env.IFOOD_ACCESS_TOKEN = jwt(OWNER, -60, "old");
  setStdioCookieSourceForTests(() => fakeChrome([jar(STRANGER)]));
  const t = await new EnvTokenProvider().getValidToken();
  assert.equal(t.token, null);
  assert.match(t.error ?? "", /outra conta/);
});

/* --------------------------- account allowlist --------------------------- */

test("allowlist gap: without ALLOWED_IFOOD_ACCOUNT_IDS, stdio accepts IFOOD_ACCOUNT_ID; HTTP's default stays closed", async () => {
  assert.equal(ALLOWED_ACCOUNT_IDS.size, 0);
  // HTTP default (no explicit policy): still nobody.
  const http = await readBrowserSession(fakeChrome([jar(OWNER)]));
  assert.equal(http.ok === false && http.reason, "not-allowed");
  // stdio: the account it is configured for.
  setStdioCookieSourceForTests(() => fakeChrome([jar(OWNER, 7200, "mine")]));
  const t = await new EnvTokenProvider().getValidToken();
  assert.equal(tagOf(t.token), "mine");
});

test("allowlist: stdio without IFOOD_ACCOUNT_ID nor ALLOWED_IFOOD_ACCOUNT_IDS accepts nobody", async () => {
  delete process.env.IFOOD_ACCOUNT_ID;
  setStdioCookieSourceForTests(() => fakeChrome([jar(OWNER)]));
  const t = await new EnvTokenProvider().getValidToken();
  assert.equal(t.token, null);
  assert.match(t.error ?? "", /não está liberada/);
});

test("allowlist: when ALLOWED_IFOOD_ACCOUNT_IDS is set, stdio honours it too", async () => {
  ALLOWED_ACCOUNT_IDS.add(STRANGER);
  try {
    setStdioCookieSourceForTests(() => fakeChrome([jar(OWNER)]));
    const t = await new EnvTokenProvider().getValidToken();
    assert.equal(t.token, null);
    assert.match(t.error ?? "", /não está liberada/);
  } finally {
    ALLOWED_ACCOUNT_IDS.delete(STRANGER);
  }
});

/* ------------------------------ persistence ------------------------------ */

test("stdio browser mode: saves the page's login encrypted, without Chrome's refresh token; old files still load", async () => {
  const key = "k".repeat(64);
  const file = new EncryptedJsonFile<Record<string, string>>(process.env.IFOOD_TOKEN_FILE!, key);

  // An old file (no device/session ids) still loads.
  await file.write({ accessToken: jwt(OWNER, 3600, "old-file"), refreshToken: "" });
  process.env.IFOOD_TOKEN_ENCRYPTION_KEY = key;
  const chrome = fakeChrome([new Error("connect ECONNREFUSED")]);
  setStdioCookieSourceForTests(() => chrome);
  assert.equal(tagOf((await new EnvTokenProvider().getValidToken()).token), "old-file");

  setStdioCookieSourceForTests(() => fakeChrome([jar(OWNER, 7200, "page")]));
  await new EnvTokenProvider().getValidToken();
  const saved = await file.read();
  assert.ok(saved);
  assert.equal(tagOf(saved.accessToken), "page");
  assert.equal(saved.deviceId, "dev-1234-5678");
  assert.equal(saved.sessionId, "ses-1234-5678");
  assert.equal(saved.refreshToken, "", "Chrome's refresh token is never stored");
});

test("stdio browser mode: nothing is written to disk without IFOOD_TOKEN_ENCRYPTION_KEY", async () => {
  setStdioCookieSourceForTests(() => fakeChrome([jar(OWNER)]));
  await new EnvTokenProvider().getValidToken();
  const file = new EncryptedJsonFile<Record<string, string>>(process.env.IFOOD_TOKEN_FILE!, "k".repeat(64));
  assert.equal(await file.read(), null);
});

/* ------------------------------ direct mode ------------------------------ */

test("stdio direct mode: unchanged, the refresh token renews and Chrome is never read", async () => {
  const chrome = fakeChrome([jar(OWNER)]);
  setStdioCookieSourceForTests(() => undefined);
  process.env.IFOOD_ACCESS_TOKEN = jwt(OWNER, -60, "old");
  process.env.IFOOD_REFRESH_TOKEN = "fake-refresh";
  const t = await new EnvTokenProvider().getValidToken();
  assert.equal(tagOf(t.token), "refreshed");
  assert.equal(refreshCalls(), 1);
  assert.equal(t.deviceId, undefined);
  assert.equal(t.sessionId, undefined);
  assert.equal(chrome.calls.length, 0);

  delete process.env.IFOOD_ACCESS_TOKEN;
  delete process.env.IFOOD_REFRESH_TOKEN;
  const none = await new EnvTokenProvider().getValidToken();
  assert.equal(none.error, "Not authenticated. Set IFOOD_ACCESS_TOKEN in the environment.");
});
