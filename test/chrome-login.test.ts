/**
 * "Entrar com o meu Chrome": login and session renewal from the iFood cookies in
 * the user's Chrome. Everything here uses fake tokens and a fake browser.
 */
const OWNER = "0f0f0f0f-1111-4222-8333-444444444444";
const STRANGER = "9a9a9a9a-5555-4666-8777-888888888888";
process.env.IFOOD_TRANSPORT = "browser";
process.env.ALLOWED_IFOOD_ACCOUNT_IDS = OWNER;

import { test, after } from "node:test";
import assert from "node:assert/strict";
import type { AddressInfo } from "node:net";

const express = (await import("express")).default;
const { setSharedBrowserTransport } = await import("../src/security/browser-transport.ts");
const { sessionFromCookies, readBrowserSession } = await import("../src/security/browser-session.ts");
const { createLoginRouter } = await import("../src/http/login-router.ts");
const { iFoodOAuthProvider } = await import("../src/http/provider.ts");
const { SessionTokenProvider, setCookieSourceForTests, startTokenRefreshLoop } = await import("../src/http/session-provider.ts");
const { UserTokenStore } = await import("../src/http/store.ts");

/* ------------------------------- fakes ------------------------------- */

const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString("base64url");
const nowSec = () => Math.floor(Date.now() / 1000);
/** A fake JWT (never a real token): header.payload.signature. */
const jwt = (sub: string, expIn: number, tag = "x") => `${b64({ alg: "none" })}.${b64({ sub, exp: nowSec() + expIn, tag })}.c2ln`;

type Jar = { name: string; value: string }[];
function jar(sub: string, expIn = 7200, tag = "x"): Jar {
  return [
    { name: "aAccessToken", value: jwt(sub, expIn, tag) },
    { name: "aRefreshToken", value: jwt(sub, 15_000_000, "r" + tag) },
    { name: "aAccountId", value: sub },
    { name: "aDeviceId", value: "dev-1234-5678" },
    { name: "aSessionId", value: "ses-1234-5678" },
    { name: "_ga", value: "GA1.1.1" },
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

/** iFood API through the (fake) browser transport: who called what. */
const ifoodCalls: string[] = [];
let customersMeStatus = 200;
setSharedBrowserTransport({
  async fetch(r: { url: string }) {
    ifoodCalls.push(r.url);
    if (r.url.includes("/v1/customers/me")) return { status: customersMeStatus, statusText: "", headers: { "content-type": "application/json" }, body: '{"id":"me"}' };
    return { status: 500, statusText: "", headers: { "content-type": "application/json" }, body: "{}" };
  },
  async close() {},
});

/* --------------------------- cookie parsing --------------------------- */

test("cookies → session: token, refresh, account, device and session ids", () => {
  const s = sessionFromCookies(jar(OWNER));
  assert.ok(s);
  assert.equal(s.accountId, OWNER);
  assert.equal(s.deviceId, "dev-1234-5678");
  assert.equal(s.sessionId, "ses-1234-5678");
  assert.ok(s.exp > nowSec());
  assert.match(s.refreshToken, /\./);
});

test("cookies → no session when logged out, not a JWT, or account cookie disagrees", () => {
  assert.equal(sessionFromCookies([{ name: "_ga", value: "1" }]), null);
  assert.equal(sessionFromCookies([{ name: "aAccessToken", value: "not-a-jwt" }]), null);
  const mixed = jar(OWNER).map((c) => (c.name === "aAccountId" ? { ...c, value: STRANGER } : c));
  assert.equal(sessionFromCookies(mixed), null);
});

test("expired login in Chrome: reloads the iFood tab once and takes the renewed one", async () => {
  const chrome = fakeChrome([jar(OWNER, -10), jar(OWNER, 7200)]);
  const r = await readBrowserSession(chrome);
  assert.equal(r.ok, true);
  assert.deepEqual(chrome.calls, [{ reload: false }, { reload: true }]);
});

test("valid login in Chrome: no reload", async () => {
  const chrome = fakeChrome([jar(OWNER)]);
  assert.equal((await readBrowserSession(chrome)).ok, true);
  assert.deepEqual(chrome.calls, [{ reload: false }]);
});

test("refused: account not allowed, other account than expected, Chrome unreachable, still expired", async () => {
  const a = await readBrowserSession(fakeChrome([jar(STRANGER)]));
  assert.equal(a.ok === false && a.reason, "not-allowed");
  const b = await readBrowserSession(fakeChrome([jar(OWNER)]), { expectAccount: STRANGER });
  assert.equal(b.ok === false && b.reason, "other-account");
  const c = await readBrowserSession(fakeChrome([new Error("connect ECONNREFUSED 127.0.0.1:9222")]));
  assert.equal(c.ok === false && c.reason, "chrome");
  const d = await readBrowserSession(fakeChrome([jar(OWNER, -10), jar(OWNER, -10)]));
  assert.equal(d.ok === false && d.reason, "expired");
});

/* ---------------------- session renewal (no refresh) ---------------------- */

test("renewal follows Chrome: new token stored, refresh token never spent", async () => {
  const store = new UserTokenStore();
  store.set(OWNER, { accessToken: jwt(OWNER, -60, "old"), refreshToken: "stale", accountId: OWNER, deviceId: "d0", sessionId: "s0" });
  const chrome = fakeChrome([jar(OWNER, 7200, "fresh")]);
  setCookieSourceForTests(() => chrome);
  ifoodCalls.length = 0;
  const t = await new SessionTokenProvider(OWNER, store).getValidToken();
  assert.equal(t.error, undefined);
  assert.equal(JSON.parse(Buffer.from((t.token ?? "").split(".")[1], "base64url").toString()).tag, "fresh");
  assert.equal(store.get(OWNER)?.accessToken, t.token);
  assert.equal(t.deviceId, "dev-1234-5678");
  assert.equal(ifoodCalls.filter((u) => u.includes("/auth/token")).length, 0, "must not call iFood's refresh endpoint");
  setCookieSourceForTests(undefined);
});

test("browser mode: a still-valid token is replaced when Chrome logged in again (other device)", async () => {
  const store = new UserTokenStore();
  const old = jwt(OWNER, 3600, "old-chrome");
  store.set(OWNER, { accessToken: old, refreshToken: "r", accountId: OWNER, deviceId: "d-old", sessionId: "s-old" });
  const chrome = fakeChrome([jar(OWNER, 7200, "new-chrome")]);
  setCookieSourceForTests(() => chrome);
  const p = new SessionTokenProvider(OWNER, store);
  const t = await p.getValidToken();
  assert.notEqual(t.token, old);
  assert.equal(t.deviceId, "dev-1234-5678");
  assert.equal(store.get(OWNER)?.sessionId, "ses-1234-5678");
  assert.ok(chrome.calls.every((c) => !c.reload), "a valid login needs no reload");
  // within the next minute, no new read of Chrome
  await p.getValidToken();
  assert.equal(chrome.calls.length, 1);
  setCookieSourceForTests(undefined);
});

test("browser mode: Chrome unreachable but saved token valid → keeps working", async () => {
  const store = new UserTokenStore();
  const tok = jwt(OWNER, 3600);
  store.set(OWNER, { accessToken: tok, refreshToken: "r", accountId: OWNER, deviceId: "d0", sessionId: "s0" });
  setCookieSourceForTests(() => fakeChrome([new Error("connect ECONNREFUSED")]));
  const t = await new SessionTokenProvider(OWNER, store).getValidToken();
  assert.equal(t.token, tok);
  assert.equal(t.error, undefined);
  setCookieSourceForTests(undefined);
});

test("browser mode: the background loop never touches Chrome (no captcha while the bot is idle)", async () => {
  const store = new UserTokenStore();
  store.set(OWNER, { accessToken: jwt(OWNER, -60), refreshToken: "r", accountId: OWNER, deviceId: "d0", sessionId: "s0" });
  const chrome = fakeChrome([jar(OWNER)]);
  setCookieSourceForTests(() => chrome);
  const stop = startTokenRefreshLoop(store, 5);
  await new Promise((r) => setTimeout(r, 40));
  stop();
  assert.equal(chrome.calls.length, 0);
  setCookieSourceForTests(undefined);
});

test("renewal never switches accounts: Chrome on another account leaves the session alone", async () => {
  const store = new UserTokenStore();
  const old = jwt(OWNER, -60, "old");
  store.set(OWNER, { accessToken: old, refreshToken: "r", accountId: OWNER, deviceId: "d0", sessionId: "s0" });
  setCookieSourceForTests(() => fakeChrome([jar(STRANGER)]));
  const t = await new SessionTokenProvider(OWNER, store).getValidToken();
  assert.equal(t.token, null);
  assert.match(t.error ?? "", /outra conta/);
  assert.equal(store.get(OWNER)?.accessToken, old);
  setCookieSourceForTests(undefined);
});

test("renewal with Chrome closed: says so instead of a bare 'expired'", async () => {
  const store = new UserTokenStore();
  store.set(OWNER, { accessToken: jwt(OWNER, -60), refreshToken: "r", accountId: OWNER, deviceId: "d0", sessionId: "s0" });
  setCookieSourceForTests(() => fakeChrome([new Error("connect ECONNREFUSED")]));
  const t = await new SessionTokenProvider(OWNER, store).getValidToken();
  assert.equal(t.token, null);
  assert.match(t.error ?? "", /Chrome/);
  setCookieSourceForTests(undefined);
});

/* ------------------------- login page and route ------------------------- */

const provider = new iFoodOAuthProvider({
  issuerUrl: new URL("http://localhost:3000"),
  resourceUrl: new URL("http://localhost:3000/mcp"),
  loginPath: "/login",
  jwtSecret: new Uint8Array(32).fill(7),
});
let chrome = fakeChrome([jar(OWNER)]);
const app = express();
app.use(createLoginRouter(provider, { chromeLogin: true, cookieSource: () => chrome }));
const offApp = express();
offApp.use(createLoginRouter(provider, { chromeLogin: false }));
const listen = (a: typeof app) =>
  new Promise<{ base: string; close: () => void }>((r) => {
    const s = a.listen(0, "127.0.0.1", () => r({ base: `http://127.0.0.1:${(s.address() as AddressInfo).port}`, close: () => s.close() }));
  });
const on = await listen(app);
const off = await listen(offApp);
after(() => {
  on.close();
  off.close();
});

function newFlow() {
  return provider.pending.create({
    clientId: "test-client",
    redirectUri: "http://localhost:7777/callback",
    scopes: ["mcp:tools"],
    codeChallenge: "challenge",
    state: "st",
  });
}
const post = (flowId: string, headers: Record<string, string> = {}) =>
  fetch(`${on.base}/login/chrome`, {
    method: "POST",
    redirect: "manual",
    // What a browser sends for our login form: our pages use Referrer-Policy: no-referrer,
    // so the form is posted with Origin: null, and Sec-Fetch-Site says it came from our page.
    headers: { "content-type": "application/x-www-form-urlencoded", "sec-fetch-site": "same-origin", origin: "null", ...headers },
    body: new URLSearchParams({ authFlow: flowId }).toString(),
  });

test("login page shows 'Entrar com o meu Chrome' only when enabled; the route doesn't exist otherwise", async () => {
  const f = newFlow();
  assert.match(await (await fetch(`${on.base}/login?authFlow=${f.flowId}`)).text(), /Entrar com o meu Chrome/);
  assert.doesNotMatch(await (await fetch(`${off.base}/login?authFlow=${f.flowId}`)).text(), /Entrar com o meu Chrome/);
  const r = await fetch(`${off.base}/login/chrome`, { method: "POST", body: new URLSearchParams({ authFlow: f.flowId }) });
  assert.equal(r.status, 404);
});

test("Chrome login: verified with iFood, session saved with Chrome's ids, code sent to the client", async () => {
  chrome = fakeChrome([jar(OWNER)]);
  customersMeStatus = 200;
  ifoodCalls.length = 0;
  const f = newFlow();
  const r = await post(f.flowId);
  assert.equal(r.status, 302);
  const loc = new URL(r.headers.get("location") ?? "");
  assert.equal(loc.origin + loc.pathname, "http://localhost:7777/callback");
  assert.ok(loc.searchParams.get("code"));
  assert.equal(loc.searchParams.get("state"), "st");
  assert.ok(ifoodCalls.some((u) => u.includes("/v1/customers/me")), "token must be checked with iFood");
  const saved = provider.userTokens.get(OWNER);
  assert.equal(saved?.deviceId, "dev-1234-5678");
  assert.equal(saved?.sessionId, "ses-1234-5678");
  assert.equal(provider.pending.get(f.flowId), undefined);
});

test("Chrome login also works when the browser sends the page's own Origin", async () => {
  chrome = fakeChrome([jar(OWNER)]);
  const r = await post(newFlow().flowId, { origin: "http://localhost:3000" });
  assert.equal(r.status, 302);
});

test("Chrome login refused through a proxy, from another site, or without the browser's same-origin mark", async () => {
  chrome = fakeChrome([jar(OWNER)]);
  for (const h of [
    { "x-forwarded-for": "100.64.0.5" },
    { forwarded: "for=100.64.0.5" },
    { "sec-fetch-site": "cross-site" },
    { "sec-fetch-site": "none" },
    { "sec-fetch-site": "" },
    { origin: "https://evil.example" },
  ]) {
    const f = newFlow();
    const r = await post(f.flowId, h);
    assert.equal(r.status, 403, JSON.stringify(h));
    assert.ok(provider.pending.get(f.flowId), "flow left untouched");
  }
  assert.equal(chrome.calls.length, 0, "Chrome must not even be read");
});

test("Chrome login: account not allowed → refused; iFood rejects the token → back to the page", async () => {
  chrome = fakeChrome([jar(STRANGER)]);
  const a = await post(newFlow().flowId);
  assert.equal(a.status, 403);
  assert.match(await a.text(), /Conta não autorizada/);
  assert.equal(provider.userTokens.get(STRANGER), undefined);

  chrome = fakeChrome([jar(OWNER)]);
  customersMeStatus = 401;
  const f = newFlow();
  const b = await post(f.flowId);
  assert.equal(b.status, 302);
  assert.match(b.headers.get("location") ?? "", /^\/login\?authFlow=/);
  assert.match(provider.pending.get(f.flowId)?.flash ?? "", /recusou/);
  customersMeStatus = 200;
});
