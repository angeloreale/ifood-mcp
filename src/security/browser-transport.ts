/**
 * Browser transport: every iFood request is made with fetch() from inside a
 * page of a real, visible Chrome that sits on https://www.ifood.com.br/.
 *
 * Why: iFood puts Cloudflare's bot check in front of its API, so requests
 * straight from Node are refused. A normal Chrome passes that check by itself
 * (no captcha solving, no disguise: plain Chrome with its own flags only), and
 * requests made from its page go out exactly like the website's own requests.
 *
 *  - Plain Chrome: only the flags listed in LAUNCH_ARGS, nothing that hides
 *    automation. If Cloudflare ever asks for a click, the human does it in the window.
 *  - Its own persistent profile (default ~/.ifood-mcp/chrome-profile, 0700),
 *    separate from the user's everyday browser.
 *  - Controlled over a pipe (no debugging port on the network).
 *  - Only iFood hosts, no redirects followed, timeout and size caps.
 *
 * Two modes:
 *  - "launch" (default): opens its own Chrome with its own profile.
 *  - "attach": connects to the user's own, already-open Chrome, through Chrome's
 *    official opt-in (chrome://inspect/#remote-debugging). Chrome asks the user
 *    "Allow remote debugging?" on every connection. Recommended instead: the
 *    iFood-only Chrome profile from scripts/ifood-chrome.sh (always open, own
 *    profile). Either way the server works in one tab of its own, only attaches
 *    to that tab (never the user's other tabs), remembers it (server-tab, in the
 *    profile dir) and comes back to that same tab on the next start, still loaded,
 *    instead of opening another one: a fresh iFood tab is what triggers the
 *    "Pressione e segure" captcha. On shutdown it disconnects without closing the browser.
 */

import { execFile } from "child_process";
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from "fs";
import { connect } from "net";
import { homedir } from "os";
import { join } from "path";

import type { Browser, ConnectOptions, Page, Target } from "puppeteer-core";

export interface BrowserFetchRequest {
  url: string;
  method: string;
  headers: Record<string, string>;
  body?: string;
  timeoutMs: number;
  maxBytes: number;
}

export interface BrowserFetchResponse {
  status: number;
  statusText: string;
  headers: Record<string, string>;
  body: string;
}

export class BrowserTransportError extends Error {
  constructor(
    message: string,
    readonly code: "TIMEOUT" | "NETWORK" | "REDIRECT" | "TOO_LARGE" | "CHALLENGE" | "LAUNCH"
  ) {
    super(message);
  }
}

const HOME_URL = "https://www.ifood.com.br/";
const HOME_ORIGIN = "https://www.ifood.com.br";

const LAUNCH_ARGS = ["--no-first-run", "--no-default-browser-check", "--window-size=1100,800"];

/** Headers a page can't (or shouldn't) set on fetch(); the browser sends its own. */
const DROP_HEADERS = new Set([
  "user-agent",
  "origin",
  "referer",
  "cookie",
  "host",
  "content-length",
  "accept-encoding",
  "connection",
]);

/**
 * Bot checks a human must clear in the iFood tab: Cloudflare ("Just a moment…")
 * and PerimeterX/HUMAN, iFood's captcha ("Pressione e segure" / "Press & Hold").
 */
const CHALLENGE_RE =
  /Just a moment|Um momento|challenge-platform|cf-chl|Verifique se você é humano|Verify you are human|px-captcha|Pressione e segure|Press (?:&|and) Hold|Access to this page has been denied|Acesso a esta página foi negado|Confirme que você é humano/i;

/** A response that is a bot check instead of an answer (retrying won't help until a human clears it). */
export function looksLikeChallenge(status: number, headers: Record<string, string>, body: string): boolean {
  if (headers["cf-mitigated"] === "challenge") return true;
  if (status !== 403 && status !== 503) return false;
  if (/text\/html/i.test(headers["content-type"] ?? "") && CHALLENGE_RE.test(body)) return true;
  // PerimeterX answers blocked API calls with JSON that points at its captcha script.
  return /"blockScript"\s*:|"appId"\s*:\s*"PX|px-captcha/.test(body.slice(0, 4000));
}

/** Runs in the page: is a bot check showing? */
function pageShowsChallenge(src: string): boolean {
  if (document.querySelector('#px-captcha, [id^="px-captcha"], iframe[src*="captcha"], iframe[src*="challenges.cloudflare"]')) return true;
  return new RegExp(src, "i").test(document.title + " " + (document.body?.innerText ?? "").slice(0, 1500));
}

/** PerimeterX's session cookie; iFood's API blocks calls made without a fresh one. */
const PX_COOKIE = "_px3";

export function browserSafeHeaders(headers: Record<string, unknown>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    const key = k.toLowerCase();
    if (v === undefined || v === null || DROP_HEADERS.has(key) || key.startsWith("sec-") || key.startsWith("proxy-")) continue;
    out[key] = String(v);
  }
  return out;
}

export interface BrowserTransportOptions {
  mode?: "launch" | "attach";
  executablePath: string;
  userDataDir: string;
  /** attach mode: the user's Chrome data dir, where Chrome writes DevToolsActivePort. */
  attachDir?: string;
  /** How long to wait for a bot check to clear (on its own, or by the human). */
  challengeTimeoutMs?: number;
  /** attach mode: systemd user service that opens the iFood Chrome, started when it is closed. */
  startService?: string;
  /** Max wait for the iFood page's anti-bot script to settle before the first call (ms). */
  settleTimeoutMs?: number;
  headless?: boolean;
  /** Tests only: a fake Chrome instead of puppeteer.connect. */
  connect?: (opts: ConnectOptions) => Promise<Browser>;
}

/** File in the Chrome profile dir that remembers which tab is the server's (attach mode). */
export const SERVER_TAB_FILE = "server-tab";

/**
 * CDP target id of a tab. Puppeteer has no public getter for it (it's the id Chrome
 * keeps for the tab while it stays open), and the target filter only gets a Target.
 */
function targetIdOf(t: Target): string | undefined {
  const id = (t as unknown as { _targetId?: unknown })._targetId;
  return typeof id === "string" && id ? id : undefined;
}

export class BrowserTransport {
  private browser?: Browser;
  private page?: Page;
  private starting?: Promise<Page>;
  /** Until when the tab's anti-bot cookie is known to be good (no need to check before each call). */
  private freshUntil = 0;

  constructor(private readonly opts: BrowserTransportOptions) {}

  /** Opens Chrome on iFood (if needed) and waits for Cloudflare to let it in. */
  async ready(): Promise<Page> {
    if (this.page && !this.page.isClosed() && this.browser?.connected) {
      if (!this.page.url().startsWith(HOME_ORIGIN)) await this.goHome(this.page);
      else await this.waitUntilClear(this.page);
      return this.page;
    }
    if (!this.starting) {
      this.starting = (this.opts.mode === "attach" ? this.attach() : this.launch()).finally(() => {
        this.starting = undefined;
      });
    }
    return this.starting;
  }

  private async launch(): Promise<Page> {
    mkdirSync(this.opts.userDataDir, { recursive: true, mode: 0o700 });
    const { default: puppeteer } = await import("puppeteer-core");
    let browser: Browser;
    try {
      browser = await puppeteer.launch({
        executablePath: this.opts.executablePath,
        userDataDir: this.opts.userDataDir,
        headless: this.opts.headless ?? false,
        pipe: true,
        ignoreDefaultArgs: true, // plain Chrome: only LAUNCH_ARGS (+ the control pipe and profile dir)
        args: LAUNCH_ARGS,
        defaultViewport: null,
        handleSIGINT: false,
        handleSIGTERM: false,
        handleSIGHUP: false,
      });
    } catch (e) {
      throw new BrowserTransportError(
        `Não consegui abrir o Chrome (${(e as Error).message.slice(0, 200)}). Confira IFOOD_BROWSER_PATH e se há tela (DISPLAY).`,
        "LAUNCH"
      );
    }
    browser.on("disconnected", () => {
      if (this.browser === browser) {
        this.browser = undefined;
        this.page = undefined;
      }
    });
    this.browser = browser;
    const page = (await browser.pages())[0] ?? (await browser.newPage());
    this.page = page;
    await this.goHome(page);
    return page;
  }

  private async attach(): Promise<Page> {
    const dir = this.attachDir();
    let endpoint = await reachableEndpoint(dir);
    // Chrome closed: open it now (only because the bot needs iFood right now).
    if (!endpoint && this.opts.startService) {
      console.error(`[browser] iFood Chrome is closed: starting it (${this.opts.startService})`);
      await startUserService(this.opts.startService);
      const until = Date.now() + 30_000;
      while (!endpoint && Date.now() < until) {
        await new Promise((r) => setTimeout(r, 500));
        endpoint = await reachableEndpoint(dir);
      }
    }
    if (!endpoint) {
      throw new BrowserTransportError(
        "O Chrome do iFood está fechado ou não aceita conexão do assistente. Abra a janela do iFood e, nela, ative chrome://inspect/#remote-debugging.",
        "LAUNCH"
      );
    }
    const connectBrowser = this.opts.connect ?? (await import("puppeteer-core")).default.connect;
    // The tab a previous run used. Read before connecting: the filter below needs it.
    const mine = this.rememberedTab(dir);
    let browser: Browser;
    try {
      // Chrome holds the connection until the user clicks "Allow" in its dialog.
      browser = await Promise.race([
        connectBrowser({
          browserWSEndpoint: endpoint,
          defaultViewport: null,
          // Only ever attach to our own tab (the one remembered from the last run, or a blank
          // one we open): never the user's other tabs, not even other iFood tabs. The window's
          // own iFood tab stays free of automation, which is where a human passes Cloudflare's
          // check and logs in.
          targetFilter: (t) => t.type() !== "page" || t.url() === "about:blank" || (!!mine && targetIdOf(t) === mine),
        }),
        new Promise<never>((_, rej) =>
          setTimeout(() => rej(new Error("ninguém clicou em Permitir a tempo")), this.opts.challengeTimeoutMs ?? 180_000)
        ),
      ]);
    } catch (e) {
      throw new BrowserTransportError(
        `Não consegui conectar no seu Chrome (${(e as Error).message.slice(0, 160)}). Quando o Chrome perguntar "Permitir depuração remota?", clique em Permitir.`,
        "LAUNCH"
      );
    }
    browser.on("disconnected", () => {
      if (this.browser === browser) {
        this.browser = undefined;
        this.page = undefined;
      }
    });
    this.browser = browser;
    // Our tab from the last run (at whatever URL it is), else a blank tab, else a new one.
    // Gone (Chrome restarted, tab closed)? Fall through quietly and remember the new one.
    const pages = await browser.pages();
    const kept = mine ? pages.find((p) => targetIdOf(p.target()) === mine) : undefined;
    const page = kept ?? pages.find((p) => p.url() === "about:blank") ?? (await browser.newPage());
    this.page = page;
    // Saved right away: the process is usually killed (stdio), so close() may never run.
    this.rememberTab(dir, page);
    if (kept && page.url().startsWith(HOME_ORIGIN)) {
      // Still on iFood: don't reload it (a reload is what brings the captcha back). The
      // first call checks the anti-bot cookie (freshUntil = 0) and reloads only if it ran out.
      console.error("[browser] back in the server's iFood tab from the last run");
      this.freshUntil = 0;
      await this.waitUntilClear(page);
    } else {
      await this.goHome(page);
    }
    return page;
  }

  /** attach mode: the Chrome profile dir (DevToolsActivePort, and our server-tab file). */
  private attachDir(): string {
    return this.opts.attachDir ?? join(homedir(), ".config", "google-chrome");
  }

  /** The target id saved in `dir` by the last run, if any. */
  private rememberedTab(dir: string): string | undefined {
    try {
      const id = readFileSync(join(dir, SERVER_TAB_FILE), "utf8").trim();
      return /^[A-Za-z0-9_-]{1,128}$/.test(id) ? id : undefined;
    } catch {
      return undefined;
    }
  }

  /** Saves our tab's target id (0600). True when it's on disk. */
  private rememberTab(dir: string, page: Page): boolean {
    const id = targetIdOf(page.target());
    if (!id) return false;
    const file = join(dir, SERVER_TAB_FILE);
    try {
      writeFileSync(file, id + "\n", { mode: 0o600 });
      chmodSync(file, 0o600); // mode only applies when the file is created
      return true;
    } catch (e) {
      console.error(`[browser] could not save the server's tab (${(e as Error).message.slice(0, 120)})`);
      return false;
    }
  }

  /** Loads the iFood home page, lets its anti-bot script settle, and waits out any bot check. */
  private async goHome(page: Page): Promise<void> {
    this.freshUntil = 0;
    await page.goto(HOME_URL, { waitUntil: "domcontentloaded", timeout: 60_000 }).catch(() => {});
    await this.settle(page);
    await this.waitUntilClear(page);
  }

  /**
   * A freshly opened (or reloaded) iFood page needs a few seconds before its API
   * calls are accepted: PerimeterX's script must run and renew its cookie. Calling
   * the API before that gets a 403 and a captcha, so wait for the cookie first.
   */
  private async settle(page: Page): Promise<void> {
    const deadline = Date.now() + (this.opts.settleTimeoutMs ?? 12_000);
    // The site keeps polling, so "idle" may never come: give it a few seconds at most.
    await page.waitForNetworkIdle({ idleTime: 800, timeout: 4000 }).catch(() => {});
    while (Date.now() < deadline) {
      if (await page.evaluate(pageShowsChallenge, CHALLENGE_RE.source).catch(() => false)) return; // a human is needed
      const left = await this.pxCookieLeftMs(page);
      if (left === undefined || left > 60_000) break; // no PerimeterX here, or its cookie is fresh
      await new Promise((r) => setTimeout(r, 500));
    }
    const left = await this.pxCookieLeftMs(page);
    // Re-check a few minutes before the cookie runs out (or in 5 min if there is none).
    this.freshUntil = Date.now() + (left && left > 60_000 ? left - 60_000 : 5 * 60_000);
  }

  /**
   * The tab has sat idle: if PerimeterX's cookie is about to run out, reload the page
   * (its script renews the cookie) instead of sending a call that would be blocked.
   */
  private async ensureFresh(page: Page): Promise<void> {
    const left = await this.pxCookieLeftMs(page);
    if (left !== undefined && left <= 60_000) {
      console.error("[browser] iFood anti-bot cookie expired: reloading the iFood tab before the call");
      await this.goHome(page);
      return;
    }
    await this.waitUntilClear(page);
    this.freshUntil = Date.now() + (left !== undefined ? left - 60_000 : 5 * 60_000);
  }

  /** ms until the tab's PerimeterX cookie expires; undefined if the site sets none; 0 if missing/expired. */
  private async pxCookieLeftMs(page: Page): Promise<number | undefined> {
    const cdp = await page.createCDPSession().catch(() => undefined);
    if (!cdp) return undefined;
    try {
      const { cookies } = (await cdp.send("Network.getCookies", { urls: [HOME_URL] })) as {
        cookies: { name: string; expires: number }[];
      };
      const px = cookies.find((c) => c.name === PX_COOKIE);
      if (!px) return cookies.some((c) => c.name.startsWith("_px")) ? 0 : undefined;
      return px.expires > 0 ? Math.max(0, px.expires * 1000 - Date.now()) : 24 * 3600_000;
    } catch {
      return undefined;
    } finally {
      await cdp.detach().catch(() => {});
    }
  }

  private async waitUntilClear(page: Page): Promise<void> {
    const deadline = Date.now() + (this.opts.challengeTimeoutMs ?? 90_000);
    let shown = false;
    while (Date.now() < deadline) {
      const challenged = await page.evaluate(pageShowsChallenge, CHALLENGE_RE.source).catch(() => true);
      if (!challenged && page.url().startsWith(HOME_ORIGIN)) {
        if (shown) {
          console.error("[browser] bot check cleared in the iFood tab");
          await this.settle(page);
        }
        return;
      }
      if (!shown && challenged) {
        shown = true;
        console.error("[browser] iFood is showing a bot check (captcha) in its tab: waiting for the human");
        await page.bringToFront().catch(() => {});
      }
      await new Promise((r) => setTimeout(r, 1000));
    }
    throw new BrowserTransportError(
      "O iFood está mostrando uma verificação (\"Pressione e segure\" / \"Confirme que é humano\") na aba do iFood, no Chrome do PC. Nenhuma busca foi feita. Resolva a verificação na aba e peça de novo.",
      "CHALLENGE"
    );
  }

  async fetch(req: BrowserFetchRequest): Promise<BrowserFetchResponse> {
    let page = await this.ready();
    // Before calling the API, make sure the tab's anti-bot cookie is still good.
    if (Date.now() >= this.freshUntil) await this.ensureFresh(page);
    let res = await this.fetchOnce(page, req);
    if (looksLikeChallenge(res.status, res.headers, res.body)) {
      // Blocked by the bot check: reload the tab so it shows the check (a human may
      // have to solve it there), wait until it's clear, then retry once.
      console.error(`[browser] bot check answered ${res.status} for ${req.method} ${new URL(req.url).pathname}; reloading the iFood tab`);
      page = await this.ready();
      await this.goHome(page);
      res = await this.fetchOnce(page, req);
      if (looksLikeChallenge(res.status, res.headers, res.body)) {
        this.freshUntil = 0;
        throw new BrowserTransportError(
          "O iFood está pedindo verificação de segurança na aba do iFood, no Chrome do PC. Resolva lá e peça de novo.",
          "CHALLENGE"
        );
      }
    }
    return res;
  }

  private async fetchOnce(page: Page, req: BrowserFetchRequest): Promise<BrowserFetchResponse> {
    const out = await page.evaluate(
      async (r: BrowserFetchRequest) => {
        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), r.timeoutMs);
        try {
          const resp = await fetch(r.url, {
            method: r.method,
            headers: r.headers,
            body: r.body,
            redirect: "manual",
            cache: "no-store",
            signal: ctrl.signal,
          });
          if (resp.type === "opaqueredirect") return { error: "REDIRECT" };
          const text = await resp.text();
          if (text.length > r.maxBytes) return { error: "TOO_LARGE" };
          const headers: Record<string, string> = {};
          resp.headers.forEach((v, k) => {
            headers[k] = v;
          });
          return { status: resp.status, statusText: resp.statusText, headers, body: text };
        } catch (e) {
          return { error: (e as Error)?.name === "AbortError" ? "TIMEOUT" : "NETWORK", detail: String(e).slice(0, 200) };
        } finally {
          clearTimeout(timer);
        }
      },
      req
    );
    if ("error" in out) {
      const code = out.error as BrowserTransportError["code"];
      const msg =
        code === "TIMEOUT"
          ? `timeout of ${req.timeoutMs}ms exceeded`
          : code === "REDIRECT"
            ? "redirect refused (iFood responses are never followed elsewhere)"
            : code === "TOO_LARGE"
              ? "response too large"
              : `network error: ${"detail" in out ? out.detail : ""}`;
      throw new BrowserTransportError(msg, code);
    }
    return out as BrowserFetchResponse;
  }

  /**
   * The iFood website's cookies, read from the server's own iFood tab (only
   * https://www.ifood.com.br/). `reload` reloads the tab first, so the website
   * renews an expired login by itself. See browser-session.ts.
   */
  async readIfoodCookies(opts: { reload: boolean }): Promise<{ name: string; value: string }[]> {
    const page = await this.ready();
    if (opts.reload) await this.goHome(page);
    const cdp = await page.createCDPSession();
    try {
      const { cookies } = (await cdp.send("Network.getCookies", { urls: [HOME_URL] })) as {
        cookies: { name: string; value: string }[];
      };
      return cookies.map((c) => ({ name: c.name, value: c.value }));
    } finally {
      await cdp.detach().catch(() => {});
    }
  }

  async close(): Promise<void> {
    const b = this.browser;
    const p = this.page;
    this.browser = undefined;
    this.page = undefined;
    if (this.opts.mode === "attach") {
      // Someone else's browser: let go of our tab without closing it (closing could close
      // the whole window when it is the last tab, e.g. the iFood-only Chrome). It stays on
      // iFood, so the next run picks it up (server-tab) without a reload. If its id can't
      // be saved, blank it instead: the next run then finds it as the blank tab.
      const dir = this.attachDir();
      let saved = false;
      try {
        saved = !!p && !p.isClosed() && this.rememberTab(dir, p);
      } catch {
        // already gone
      }
      if (p && !saved) await p.goto("about:blank", { timeout: 3000 }).catch(() => {});
      await b?.disconnect().catch(() => {});
    } else {
      await b?.close().catch(() => {});
    }
  }
}

/* ------------------------- finding / starting Chrome ------------------------- */

/** The DevTools endpoint Chrome wrote in `dir`, if something is listening on it right now. */
async function reachableEndpoint(dir: string): Promise<string | undefined> {
  let port: string, path: string;
  try {
    [port, path] = readFileSync(join(dir, "DevToolsActivePort"), "utf8").trim().split("\n");
  } catch {
    return undefined;
  }
  if (!/^\d+$/.test(port) || !path?.startsWith("/devtools/browser/")) return undefined;
  // The file outlives Chrome: check the port is really open.
  const open = await new Promise<boolean>((resolve) => {
    const sock = connect({ host: "127.0.0.1", port: Number(port) });
    const done = (ok: boolean) => {
      sock.destroy();
      resolve(ok);
    };
    sock.setTimeout(1000, () => done(false));
    sock.once("connect", () => done(true));
    sock.once("error", () => done(false));
  });
  return open ? `ws://127.0.0.1:${port}${path}` : undefined;
}

/** `systemctl --user start <name>` (no shell; the name is checked). */
async function startUserService(name: string): Promise<void> {
  if (!/^[A-Za-z0-9@._-]+$/.test(name)) throw new BrowserTransportError(`invalid service name: ${name}`, "LAUNCH");
  await new Promise<void>((resolve, reject) =>
    execFile("systemctl", ["--user", "start", name], { timeout: 15_000 }, (err) =>
      err ? reject(new BrowserTransportError(`não consegui abrir o Chrome do iFood (${err.message.slice(0, 120)})`, "LAUNCH")) : resolve()
    )
  );
}

/* ------------------------------ singleton ------------------------------- */

let shared: BrowserTransport | undefined;

export function browserTransportFromEnv(): BrowserTransport {
  if (!shared) {
    shared = new BrowserTransport({
      mode: process.env.IFOOD_BROWSER_MODE === "attach" ? "attach" : "launch",
      attachDir: process.env.IFOOD_BROWSER_ATTACH_DIR || undefined,
      startService: process.env.IFOOD_BROWSER_START_SERVICE || undefined,
      executablePath: process.env.IFOOD_BROWSER_PATH || "/usr/bin/google-chrome",
      userDataDir: process.env.IFOOD_BROWSER_PROFILE || join(homedir(), ".ifood-mcp", "chrome-profile"),
      headless: process.env.IFOOD_BROWSER_HEADLESS === "1",
      challengeTimeoutMs: (Number(process.env.IFOOD_BROWSER_CHALLENGE_TIMEOUT_SEC) || 90) * 1000,
    });
  }
  return shared;
}

/** Tests only: replace the shared transport with a fake. */
export function setSharedBrowserTransport(
  t: (Pick<BrowserTransport, "fetch" | "close"> & Partial<Pick<BrowserTransport, "readIfoodCookies">>) | undefined
): void {
  shared = t as BrowserTransport | undefined;
}

export async function closeSharedBrowser(): Promise<void> {
  await shared?.close();
}

/**
 * stdio mode: the client usually ends the server by closing stdin or with a signal,
 * not by a clean shutdown. Release the iFood tab then (close() saves which tab is
 * ours), at most once, and never let a dead browser keep the process alive.
 */
export function releaseBrowserOnExit(
  deps: {
    proc?: Pick<NodeJS.Process, "once">;
    stdin?: Pick<NodeJS.ReadStream, "once">;
    close?: () => Promise<void>;
    exit?: (code: number) => void;
  } = {}
): () => Promise<void> {
  const proc = deps.proc ?? process;
  const stdin = deps.stdin ?? process.stdin;
  const close = deps.close ?? closeSharedBrowser;
  const exit = deps.exit ?? ((code: number) => process.exit(code));
  let done: Promise<void> | undefined;
  const release = () =>
    (done ??= (async () => {
      // A hung Chrome must not hold the exit.
      const timer = setTimeout(() => exit(0), 5000);
      timer.unref?.();
      await close().catch(() => {});
      clearTimeout(timer);
      exit(0);
    })());
  proc.once("SIGTERM", () => void release());
  proc.once("SIGINT", () => void release());
  stdin.once("end", () => void release());
  stdin.once("close", () => void release());
  return release;
}
