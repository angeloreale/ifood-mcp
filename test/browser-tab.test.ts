/**
 * attach mode keeps ONE iFood tab across restarts (server-tab in the profile dir),
 * so it never opens fresh tabs that bring back iFood's captcha. Fake Chrome only:
 * no real browser, no real tokens.
 */
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createServer, type AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

const { BrowserTransport, SERVER_TAB_FILE, releaseBrowserOnExit } = await import("../src/security/browser-transport.ts");

const HOME = "https://www.ifood.com.br/";

/* ------------------------------- fakes ------------------------------- */

/** Something listening, so the DevToolsActivePort check passes. */
const devtools = createServer((s) => s.destroy());
await new Promise<void>((r) => devtools.listen(0, "127.0.0.1", r));
const port = (devtools.address() as AddressInfo).port;
const dirs: string[] = [];
after(() => {
  devtools.close();
  for (const d of dirs) rmSync(d, { recursive: true, force: true });
});

function profileDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "ifood-tab-"));
  dirs.push(dir);
  writeFileSync(join(dir, "DevToolsActivePort"), `${port}\n/devtools/browser/fake-browser\n`);
  return dir;
}

/** A tab of the fake Chrome. `pxLeftMs`: how long its anti-bot cookie still lasts. */
class FakeTab {
  gotos: string[] = [];
  closed = false;
  pxLeftMs = 30 * 60_000;
  constructor(readonly id: string, public href: string) {}
  url() {
    return this.href;
  }
  target() {
    return { _targetId: this.id, type: () => "page", url: () => this.href };
  }
  isClosed() {
    return this.closed;
  }
  async goto(u: string) {
    this.gotos.push(u);
    this.href = u;
    return null;
  }
  async evaluate() {
    return false; // no bot check showing
  }
  async waitForNetworkIdle() {}
  async bringToFront() {}
  async createCDPSession() {
    return {
      send: async () => ({ cookies: [{ name: "_px3", value: "fake", expires: (Date.now() + this.pxLeftMs) / 1000 }] }),
      detach: async () => {},
    };
  }
}

/** Fake Chrome with `tabs` open; connect() only exposes the tabs the target filter lets through. */
function fakeChrome(tabs: FakeTab[]) {
  let n = 0;
  const seen: FakeTab[] = [];
  const opened: FakeTab[] = [];
  const connect = async (o: { targetFilter?: (t: any) => boolean }) => {
    const visible = tabs.filter((t) => o.targetFilter?.(t.target()) ?? true);
    seen.splice(0, seen.length, ...visible);
    return {
      connected: true,
      on() {},
      async pages() {
        return [...visible, ...opened];
      },
      async newPage() {
        const t = new FakeTab(`NEWTAB${++n}`, "about:blank");
        opened.push(t);
        tabs.push(t);
        return t;
      },
      async disconnect() {},
    } as any;
  };
  return { connect, seen, opened };
}

function transport(dir: string, connect: any) {
  return new BrowserTransport({
    mode: "attach",
    attachDir: dir,
    executablePath: "/nonexistent",
    userDataDir: dir,
    connect,
    settleTimeoutMs: 50,
    challengeTimeoutMs: 200,
  });
}

const saved = (dir: string) => readFileSync(join(dir, SERVER_TAB_FILE), "utf8").trim();

/* ------------------------------- tests ------------------------------- */

test("reattaches to the remembered tab at any URL, without reloading it", async () => {
  const dir = profileDir();
  writeFileSync(join(dir, SERVER_TAB_FILE), "SERVERTAB1\n", { mode: 0o600 });
  const ours = new FakeTab("SERVERTAB1", `${HOME}restaurantes`);
  const blank = new FakeTab("BLANK1", "about:blank");
  const chrome = fakeChrome([ours, blank]);
  const t = transport(dir, chrome.connect);

  assert.equal(await t.ready(), ours);
  assert.deepEqual(ours.gotos, [], "no reload just for reattaching");
  assert.equal(chrome.opened.length, 0);
  assert.equal(saved(dir), "SERVERTAB1");

  // First call: the anti-bot cookie is still good, so still no reload.
  (ours as any).evaluate = async (_fn: unknown, a: unknown) => (typeof a === "object" ? { status: 200, statusText: "", headers: {}, body: "{}" } : false);
  await t.fetch({ url: `${HOME}x`, method: "GET", headers: {}, timeoutMs: 1000, maxBytes: 1000 });
  assert.deepEqual(ours.gotos, []);
});

test("reattached tab reloads only when its anti-bot cookie ran out", async () => {
  const dir = profileDir();
  writeFileSync(join(dir, SERVER_TAB_FILE), "SERVERTAB2\n");
  const ours = new FakeTab("SERVERTAB2", HOME);
  ours.pxLeftMs = 10_000;
  const t = transport(dir, fakeChrome([ours]).connect);
  await t.ready();
  assert.deepEqual(ours.gotos, []);
  (ours as any).evaluate = async (_fn: unknown, a: unknown) => (typeof a === "object" ? { status: 200, statusText: "", headers: {}, body: "{}" } : false);
  await t.fetch({ url: `${HOME}x`, method: "GET", headers: {}, timeoutMs: 1000, maxBytes: 1000 });
  assert.deepEqual(ours.gotos, [HOME], "the freshness check asked for it");
});

test("remembered tab on another site is taken back to iFood", async () => {
  const dir = profileDir();
  writeFileSync(join(dir, SERVER_TAB_FILE), "SERVERTAB3\n");
  const ours = new FakeTab("SERVERTAB3", "https://example.com/");
  assert.equal(await transport(dir, fakeChrome([ours]).connect).ready(), ours);
  assert.deepEqual(ours.gotos, [HOME]);
});

test("stale remembered id: falls back to the blank tab quietly and rewrites the file", async () => {
  const dir = profileDir();
  writeFileSync(join(dir, SERVER_TAB_FILE), "GONE1\n");
  const blank = new FakeTab("BLANK2", "about:blank");
  const chrome = fakeChrome([blank]);
  assert.equal(await transport(dir, chrome.connect).ready(), blank);
  assert.deepEqual(blank.gotos, [HOME]);
  assert.equal(chrome.opened.length, 0);
  assert.equal(saved(dir), "BLANK2");
});

test("opens a new tab only when there is neither the remembered tab nor a blank one", async () => {
  const dir = profileDir();
  writeFileSync(join(dir, SERVER_TAB_FILE), "GONE2\n");
  const chrome = fakeChrome([new FakeTab("USERTAB1", HOME)]);
  const page = await transport(dir, chrome.connect).ready();
  assert.equal(chrome.opened.length, 1);
  assert.equal(page, chrome.opened[0]);
  assert.equal(saved(dir), "NEWTAB1");
});

test("never attaches to the user's own tabs, not even their iFood tab", async () => {
  const dir = profileDir();
  writeFileSync(join(dir, SERVER_TAB_FILE), "SERVERTAB4\n");
  const ours = new FakeTab("SERVERTAB4", HOME);
  const users = [new FakeTab("USERTAB2", HOME), new FakeTab("USERTAB3", "https://mail.example/")];
  const chrome = fakeChrome([...users, ours]);
  assert.equal(await transport(dir, chrome.connect).ready(), ours);
  assert.deepEqual(chrome.seen.map((t) => t.id), ["SERVERTAB4"]);
  for (const u of users) assert.deepEqual(u.gotos, []);

  // Without a remembered id, only blank tabs are visible.
  const dir2 = profileDir();
  const chrome2 = fakeChrome([new FakeTab("USERTAB4", HOME), new FakeTab("BLANK3", "about:blank")]);
  await transport(dir2, chrome2.connect).ready();
  assert.deepEqual(chrome2.seen.map((t) => t.id), ["BLANK3"]);
});

test("server-tab is 0600, written at once, and survives an unclean exit", async () => {
  const dir = profileDir();
  const tabs = [new FakeTab("BLANK4", "about:blank")];
  const chrome = fakeChrome(tabs);
  await transport(dir, chrome.connect).ready();
  assert.equal(statSync(join(dir, SERVER_TAB_FILE)).mode & 0o777, 0o600);
  assert.equal(saved(dir), "BLANK4");

  // "killed": no close(). The next run finds the same tab, still on iFood, and doesn't reload it.
  const before = tabs[0].gotos.length;
  const next = fakeChrome(tabs);
  assert.equal(await transport(dir, next.connect).ready(), tabs[0]);
  assert.equal(tabs[0].gotos.length, before);
  assert.equal(next.opened.length, 0);
});

test("close() lets go of the tab and leaves it on iFood for the next run", async () => {
  const dir = profileDir();
  const tab = new FakeTab("BLANK5", "about:blank");
  const t = transport(dir, fakeChrome([tab]).connect);
  await t.ready();
  await t.close();
  await t.close(); // idempotent
  assert.equal(tab.href, HOME);
  assert.equal(saved(dir), "BLANK5");
});

test("SIGTERM, SIGINT and stdin close release the tab once, without throwing", async () => {
  for (const ev of ["SIGTERM", "SIGINT", "end", "close"]) {
    const proc = new EventEmitter();
    const stdin = new EventEmitter();
    let closes = 0;
    const exits: number[] = [];
    releaseBrowserOnExit({
      proc: proc as any,
      stdin: stdin as any,
      close: async () => {
        closes++;
        throw new Error("browser already gone");
      },
      exit: (c) => exits.push(c),
    });
    const src = ev.startsWith("SIG") ? proc : stdin;
    src.emit(ev);
    stdin.emit("end");
    proc.emit("SIGTERM");
    await new Promise((r) => setImmediate(r));
    assert.equal(closes, 1, ev);
    assert.deepEqual(exits, [0], ev);
  }

  // The real close() on a browser that already went away doesn't throw either.
  const dir = profileDir();
  const tab = new FakeTab("BLANK6", "about:blank");
  const t = transport(dir, fakeChrome([tab]).connect);
  await t.ready();
  tab.closed = true;
  const exits: number[] = [];
  await releaseBrowserOnExit({ proc: new EventEmitter() as any, stdin: new EventEmitter() as any, close: () => t.close(), exit: (c) => exits.push(c) })();
  assert.deepEqual(exits, [0]);
  assert.equal(saved(dir), "BLANK6");
});
