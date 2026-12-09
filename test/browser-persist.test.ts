import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const axios = (await import("axios")).default;
const { browserAdapter } = await import("../src/security/net.ts");
const { setSharedBrowserTransport, looksLikeChallenge, browserSafeHeaders, BrowserTransportError } = await import(
  "../src/security/browser-transport.ts"
);
const { InMemoryClientsStore, RefreshTokenStore, UserTokenStore } = await import("../src/http/store.ts");
const { StatePersistence } = await import("../src/http/persist.ts");
const { EncryptedJsonFile } = await import("../src/security/secure-file.ts");

type Req = { url: string; method: string; headers: Record<string, string>; body?: string; timeoutMs: number };

function fakeTransport(reply: (r: Req) => { status: number; body: string; headers?: Record<string, string> } | Error) {
  const seen: Req[] = [];
  setSharedBrowserTransport({
    async fetch(r: Req) {
      seen.push(r);
      const out = reply(r);
      if (out instanceof Error) throw out;
      return { status: out.status, statusText: "", headers: out.headers ?? { "content-type": "application/json" }, body: out.body };
    },
    async close() {},
  });
  return seen;
}

const http = axios.create({ adapter: browserAdapter, timeout: 1234, maxRedirects: 0 });

test("browser adapter: sends method, query, JSON body and safe headers; parses JSON", async () => {
  const seen = fakeTransport(() => ({ status: 200, body: '{"ok":true,"n":1}' }));
  const res = await http.post(
    "https://www.ifood.com.br/site-api/v2/cardstack/search/results",
    { a: 1 },
    { params: { term: "leite condensado", size: 20 }, headers: { authorization: "Bearer x", "user-agent": "axios", cookie: "c=1", "x-ifood-device-id": "d" } }
  );
  assert.deepEqual(res.data, { ok: true, n: 1 });
  assert.equal(seen[0].method, "POST");
  assert.match(seen[0].url, /\?term=leite\+condensado&size=20$/);
  assert.equal(seen[0].body, '{"a":1}');
  assert.equal(seen[0].timeoutMs, 1234);
  assert.equal(seen[0].headers.authorization, "Bearer x");
  assert.equal(seen[0].headers["x-ifood-device-id"], "d");
  assert.equal(seen[0].headers["user-agent"], undefined);
  assert.equal(seen[0].headers.cookie, undefined);
});

test("browser adapter: non-2xx becomes an AxiosError with the response", async () => {
  fakeTransport(() => ({ status: 401, body: '{"message":"expired"}' }));
  await assert.rejects(http.get("https://www.ifood.com.br/site-api/v1/customers/me"), (e: any) => {
    assert.equal(e.response.status, 401);
    assert.equal(e.response.data.message, "expired");
    return true;
  });
});

test("browser adapter: refuses non-iFood hosts before touching the browser", async () => {
  const seen = fakeTransport(() => ({ status: 200, body: "{}" }));
  await assert.rejects(http.get("https://evil.example/x"), /not an iFood host/);
  await assert.rejects(http.get("http://www.ifood.com.br/x"), /not an iFood host/);
  assert.equal(seen.length, 0);
});

test("browser adapter: timeouts map to ECONNABORTED", async () => {
  fakeTransport(() => new BrowserTransportError("timeout of 1234ms exceeded", "TIMEOUT"));
  await assert.rejects(http.get("https://www.ifood.com.br/x"), (e: any) => e.code === "ECONNABORTED");
});

test("challenge detection and header filtering", () => {
  assert.equal(looksLikeChallenge(403, { "content-type": "text/html" }, "<title>Just a moment...</title>"), true);
  assert.equal(looksLikeChallenge(403, { "content-type": "text/html; charset=UTF-8" }, "<title>Um momento…</title>"), true);
  assert.equal(looksLikeChallenge(200, { "cf-mitigated": "challenge" }, ""), true);
  assert.equal(looksLikeChallenge(403, { "content-type": "application/json" }, '{"error":"forbidden"}'), false);
  // PerimeterX (iFood's "Pressione e segure" captcha)
  const px = '{"appId":"PXFAKE123","jsClientSrc":"/fake/init.js","firstPartyEnabled":true,"vid":"x","uuid":"y","hostUrl":"/fake/xhr","blockScript":"/fake/captcha.js"}';
  assert.equal(looksLikeChallenge(403, { "content-type": "application/json" }, px), true);
  assert.equal(looksLikeChallenge(403, { "content-type": "text/html" }, '<div id="px-captcha"></div><p>Pressione e segure</p>'), true);
  assert.equal(looksLikeChallenge(200, { "content-type": "application/json" }, px), false, "only error statuses");
  assert.equal(looksLikeChallenge(429, { "content-type": "application/json" }, '{"message":"Too Many Requests"}'), false);
  assert.deepEqual(browserSafeHeaders({ Origin: "x", "Sec-Fetch-Mode": "cors", Accept: "a", "X-Foo": 1, skip: undefined }), {
    accept: "a",
    "x-foo": "1",
  });
  setSharedBrowserTransport(undefined);
});

test("login state survives a restart, encrypted on disk", async () => {
  const dir = mkdtempSync(join(tmpdir(), "ifood-state-"));
  const path = join(dir, "state.enc");
  const key = "k".repeat(64);
  const mk = () => ({ clientsStore: new InMemoryClientsStore(), refreshTokens: new RefreshTokenStore(), userTokens: new UserTokenStore() });

  const a = mk();
  const pa = new StatePersistence(new EncryptedJsonFile(path, key), a, 5);
  pa.attach();
  const client = await a.clientsStore.registerClient({ redirect_uris: ["http://127.0.0.1:5555/callback"], client_name: "Hermes Agent" } as never);
  const rt = a.refreshTokens.create({ clientId: client.client_id, userSub: "acc-1", scopes: ["mcp:tools"] });
  a.refreshTokens.create({ clientId: client.client_id, userSub: "acc-1", scopes: [] }, -10); // already expired
  a.userTokens.set("acc-1", { accessToken: "ifood-access-SECRET", refreshToken: "ifood-refresh-SECRET", accountId: "acc-1", deviceId: "d", sessionId: "s" });
  await pa.flush();

  const raw = readFileSync(path, "utf8");
  assert.ok(!raw.includes("ifood-refresh-SECRET") && !raw.includes(rt.refreshToken), "not plaintext");
  assert.equal(statSync(path).mode & 0o777, 0o600);

  // "restart"
  const b = mk();
  const pb = new StatePersistence(new EncryptedJsonFile(path, key), b, 5);
  assert.equal(await pb.load(), 1);
  assert.equal(b.clientsStore.getClient(client.client_id)?.client_name, "Hermes Agent");
  assert.equal(b.userTokens.get("acc-1")?.refreshToken, "ifood-refresh-SECRET");
  assert.equal(b.refreshTokens.countForUser("acc-1"), 1, "expired refresh token not restored");
  assert.equal(b.refreshTokens.take(rt.refreshToken)?.userSub, "acc-1");

  // logout is saved too
  pb.attach();
  b.userTokens.delete("acc-1");
  await pb.flush();
  const c = mk();
  assert.equal(await new StatePersistence(new EncryptedJsonFile(path, key), c).load(), 0);

  // wrong key → nothing restored, no crash
  assert.equal(await new StatePersistence(new EncryptedJsonFile(path, "x".repeat(64)), mk()).load(), 0);
  rmSync(dir, { recursive: true, force: true });
});
