import { test } from "node:test";
import assert from "node:assert/strict";
import { AxiosError, type AxiosAdapter, type InternalAxiosRequestConfig } from "axios";

import { PacerBusyError, RequestPacer, bucketFor, isRetryable, parseRetryAfter } from "../src/security/pacer.ts";
import { pacedAdapter } from "../src/security/net.ts";

/** A fake clock: sleep() just moves time forward, so tests run instantly. */
function fakeClock() {
  let t = 1_000_000;
  return {
    now: () => t,
    sleep: async (ms: number) => {
      t += ms;
    },
    get t() {
      return t;
    },
  };
}

function pacer(clock = fakeClock(), over: Partial<ConstructorParameters<typeof RequestPacer>[0]> = {}) {
  return new RequestPacer({ searchGapMs: 2000, defaultGapMs: 300, cooldownMs: 20_000, maxWaitMs: 30_000, now: clock.now, sleep: clock.sleep, ...over });
}

const SEARCH = "https://www.ifood.com.br/site-api/v2/cardstack/search/results?term=leite";
const CART = "https://www.ifood.com.br/site-api/v1/carts/abc/items";

test("pacer: buckets and retry rules", () => {
  assert.equal(bucketFor(SEARCH), "search");
  assert.equal(bucketFor("https://marketplace.ifood.com.br/v1/merchants/x/catalog"), "search");
  assert.equal(bucketFor(CART), "default");
  assert.equal(isRetryable("get", CART), true);
  assert.equal(isRetryable("post", SEARCH), true);
  assert.equal(isRetryable("post", CART), false);
  assert.equal(isRetryable("put", "https://www.ifood.com.br/site-api/v2/carts/abc/paymentMethod"), false);
  assert.equal(isRetryable("post", "https://www.ifood.com.br/site-api/v1/carts/abc/checkout"), false);
  assert.equal(parseRetryAfter("7"), 7);
  assert.equal(parseRetryAfter(undefined), undefined);
  assert.equal(parseRetryAfter("soon"), undefined);
});

test("pacer: parallel searches run one at a time, 2s apart", async () => {
  const clock = fakeClock();
  const p = pacer(clock);
  const starts: number[] = [];
  let running = 0;
  let maxRunning = 0;
  const job = () =>
    p.run("search", async () => {
      running++;
      maxRunning = Math.max(maxRunning, running);
      starts.push(clock.t);
      await Promise.resolve();
      running--;
    });
  await Promise.all([job(), job(), job(), job()]);
  assert.equal(maxRunning, 1);
  for (let i = 1; i < starts.length; i++) assert.ok(starts[i] - starts[i - 1] >= 2000, `gap ${starts[i] - starts[i - 1]}`);
});

test("pacer: other calls only keep the small gap", async () => {
  const clock = fakeClock();
  const p = pacer(clock);
  const starts: number[] = [];
  await Promise.all([1, 2, 3].map(() => p.run("default", async () => void starts.push(clock.t))));
  assert.deepEqual(starts.map((s) => s - starts[0]), [0, 300, 600]);
});

test("pacer: a search that would wait too long fails fast, a cart call still waits its turn", async () => {
  const clock = fakeClock();
  const p = pacer(clock, { maxWaitMs: 5000 });
  const ran: string[] = [];
  const all = [1, 2, 3].map((i) => p.run("search", async () => void ran.push(`s${i}`)));
  await assert.rejects(p.run("search", async () => void ran.push("s4")), PacerBusyError);
  all.push(p.run("default", async () => void ran.push("cart")));
  await Promise.all(all);
  assert.deepEqual(ran, ["s1", "s2", "s3", "cart"]);
});

test("pacer: after a 429 the bucket waits Retry-After (or the default cooldown)", async () => {
  const clock = fakeClock();
  const p = pacer(clock);
  assert.equal(p.rateLimited("search", 12), 12_000);
  const before = clock.t;
  await p.run("search", async () => {});
  assert.ok(clock.t - before >= 12_000);
  assert.equal(p.rateLimited("search"), 20_000);
  assert.equal(p.rateLimited("search", 99_999), 5 * 60_000, "Retry-After is capped");
  await assert.rejects(p.run("search", async () => {}), PacerBusyError);
  await p.run("default", async () => {}); // other calls are not held by a search cooldown
});

/* ------------------------------ pacedAdapter ------------------------------ */

function fakeAdapter(statuses: number[], headers: Record<string, string> = {}) {
  const calls: string[] = [];
  const adapter: AxiosAdapter = async (config) => {
    calls.push(`${config.method} ${config.url}`);
    const status = statuses.shift() ?? 200;
    const response = { data: { ok: status === 200 }, status, statusText: "", headers, config, request: undefined };
    if (status === 200) return response;
    throw new AxiosError(`status ${status}`, "ERR_BAD_REQUEST", config, undefined, response);
  };
  return { adapter, calls };
}

const cfg = (method: string, url: string) => ({ method, url, headers: {} }) as unknown as InternalAxiosRequestConfig;

test("paced adapter: a search that gets 429 is retried once after Retry-After", async () => {
  const clock = fakeClock();
  const { adapter, calls } = fakeAdapter([429, 200], { "retry-after": "5" });
  const before = clock.t;
  const res = await pacedAdapter(adapter, pacer(clock))(cfg("post", SEARCH));
  assert.equal(res.status, 200);
  assert.equal(calls.length, 2);
  assert.ok(clock.t - before >= 5000);
});

test("paced adapter: a second 429 is reported, not retried again", async () => {
  const { adapter, calls } = fakeAdapter([429, 429, 200]);
  const err = await pacedAdapter(adapter, pacer())(cfg("post", SEARCH)).catch((e) => e);
  assert.equal(err.response.status, 429);
  assert.equal(calls.length, 2);
});

test("paced adapter: cart, payment and checkout are NEVER retried", async () => {
  for (const [method, url] of [
    ["post", CART],
    ["put", "https://www.ifood.com.br/site-api/v2/carts/abc/paymentMethod"],
    ["post", "https://www.ifood.com.br/site-api/v1/carts/abc/checkout"],
  ]) {
    const { adapter, calls } = fakeAdapter([429, 200]);
    const err = await pacedAdapter(adapter, pacer())(cfg(method, url)).catch((e) => e);
    assert.equal(err.response.status, 429, url);
    assert.equal(calls.length, 1, url);
  }
});

test("paced adapter: a long Retry-After is reported instead of hanging", async () => {
  const { adapter, calls } = fakeAdapter([429, 200], { "retry-after": "120" });
  const p = pacer();
  const err = await pacedAdapter(adapter, p)(cfg("post", SEARCH)).catch((e) => e);
  assert.equal(err.response.status, 429);
  assert.equal(calls.length, 1);
  // the next search fails fast with our own message, without touching iFood
  const busy = await pacedAdapter(adapter, p)(cfg("post", SEARCH)).catch((e) => e);
  assert.equal(busy.code, "ERR_RATE_LIMITED");
  assert.match(busy.message, /one at a time/);
  assert.equal(calls.length, 1);
});

test("paced adapter: other errors pass through untouched", async () => {
  const { adapter, calls } = fakeAdapter([403]);
  const err = await pacedAdapter(adapter, pacer())(cfg("get", SEARCH)).catch((e) => e);
  assert.equal(err.response.status, 403);
  assert.equal(calls.length, 1);
});
