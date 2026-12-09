/**
 * Outbound network hardening shared by every iFood call.
 *
 *  - Base URLs may only point at iFood hosts over HTTPS (a typo or a malicious
 *    env override can't ship your bearer token somewhere else).
 *  - Redirects are never followed (fail closed instead of forwarding tokens).
 *  - Timeouts and response-size caps so a slow/huge upstream can't hang the server.
 *  - Path parameters are validated and URL-encoded (no `../` path injection).
 *  - Secrets are redacted from anything we hand back to the model.
 */

import "dotenv/config";
import axios, { AxiosError, AxiosHeaders, type AxiosAdapter, type AxiosResponse } from "axios";

import { BrowserTransportError, browserSafeHeaders, browserTransportFromEnv } from "./browser-transport.js";
import { PacerBusyError, RequestPacer, bucketFor, isRetryable, parseRetryAfter } from "./pacer.js";

const ALLOWED_IFOOD_HOSTS = new Set([
  "www.ifood.com.br",
  "wsloja.ifood.com.br",
  "marketplace.ifood.com.br",
  "cw-marketplace.ifood.com.br",
]);

export function assertIfoodUrl(raw: string, name: string): string {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw new Error(`${name} is not a valid URL`);
  }
  if (
    u.protocol !== "https:" ||
    !ALLOWED_IFOOD_HOSTS.has(u.hostname) ||
    u.port ||
    u.username ||
    u.password ||
    u.search ||
    u.hash
  ) {
    throw new Error(
      `${name} must be a plain https:// URL on an iFood host (${[...ALLOWED_IFOOD_HOSTS].join(", ")})`
    );
  }
  return raw.replace(/\/$/, "");
}

export const MAIN_URL = assertIfoodUrl(
  process.env.IFOOD_MAIN_URL || "https://www.ifood.com.br/site-api",
  "IFOOD_MAIN_URL"
);
export const WSLOJA_URL = assertIfoodUrl(
  process.env.IFOOD_WSLOJA_URL || "https://wsloja.ifood.com.br/ifood-ws-v3",
  "IFOOD_WSLOJA_URL"
);
export const REFRESH_URL = assertIfoodUrl(
  process.env.IFOOD_REFRESH_URL || `${MAIN_URL}/v1/auth/token`,
  "IFOOD_REFRESH_URL"
);

const MAX_RESPONSE_BYTES = 8 * 1024 * 1024;

/**
 * "browser": requests go through a real Chrome page (see browser-transport.ts),
 * needed since iFood's Cloudflare refuses non-browser clients.
 * "direct" (default): plain HTTPS from Node.
 */
export const IFOOD_TRANSPORT = process.env.IFOOD_TRANSPORT === "browser" ? "browser" : "direct";

/** Axios adapter that hands each request to the browser transport. */
export const browserAdapter: AxiosAdapter = async (config) => {
  const url = axios.getUri(config);
  const u = new URL(url);
  if (u.protocol !== "https:" || !ALLOWED_IFOOD_HOSTS.has(u.hostname)) {
    throw new AxiosError(`refused: ${u.hostname} is not an iFood host`, "ERR_BAD_REQUEST", config);
  }
  const body =
    config.data === undefined || config.data === null
      ? undefined
      : typeof config.data === "string"
        ? config.data
        : JSON.stringify(config.data);
  let res;
  try {
    res = await browserTransportFromEnv().fetch({
      url,
      method: (config.method ?? "get").toUpperCase(),
      headers: browserSafeHeaders(AxiosHeaders.from(config.headers as never).toJSON()),
      body,
      timeoutMs: config.timeout || 20_000,
      maxBytes: MAX_RESPONSE_BYTES,
    });
  } catch (e) {
    if (e instanceof BrowserTransportError) {
      throw new AxiosError(e.message, e.code === "TIMEOUT" ? "ECONNABORTED" : "ERR_NETWORK", config);
    }
    throw e;
  }
  const response: AxiosResponse = {
    data: res.body,
    status: res.status,
    statusText: res.statusText,
    headers: res.headers,
    config,
    request: undefined,
  };
  const validate = config.validateStatus ?? ((s: number) => s >= 200 && s < 300);
  if (validate(res.status)) return response;
  throw new AxiosError(
    `Request failed with status code ${res.status}`,
    res.status >= 500 ? "ERR_BAD_RESPONSE" : "ERR_BAD_REQUEST",
    config,
    undefined,
    response
  );
};

/* ------------------------------ request pacing ----------------------------- */

function envMs(name: string, fallback: number): number {
  const n = Number(process.env[name]);
  return Number.isFinite(n) && n >= 0 ? n : fallback;
}

/**
 * Shared queue for every request to iFood. iFood answers 429 ("too many requests")
 * when an assistant fires searches in a burst, and then blocks searches for a while.
 */
export const ifoodPacer = new RequestPacer({
  searchGapMs: envMs("IFOOD_SEARCH_GAP_MS", 2_000),
  defaultGapMs: envMs("IFOOD_REQUEST_GAP_MS", 300),
  cooldownMs: envMs("IFOOD_RATE_LIMIT_COOLDOWN_MS", 20_000),
  maxWaitMs: envMs("IFOOD_QUEUE_MAX_WAIT_MS", 30_000),
});

/**
 * Wraps an adapter with the pacer: one request at a time, spaced out. On a 429 the
 * bucket cools down, and a read-only request is retried once after the cooldown.
 * Requests that change something (cart, payment, checkout) are never retried.
 */
export function pacedAdapter(inner: AxiosAdapter, pacer: RequestPacer = ifoodPacer): AxiosAdapter {
  return async (config) => {
    const url = axios.getUri(config);
    const bucket = bucketFor(url);
    const send = async () => {
      try {
        return await pacer.run(bucket, () => inner(config));
      } catch (e) {
        if (e instanceof PacerBusyError) throw new AxiosError(e.message, "ERR_RATE_LIMITED", config);
        throw e;
      }
    };
    const on429 = (e: unknown): number | undefined => {
      const res = (e as AxiosError).response;
      if (res?.status !== 429) return undefined;
      const retryAfter = parseRetryAfter(AxiosHeaders.from(res.headers as never).get("retry-after"));
      const ms = pacer.rateLimited(bucket, retryAfter);
      console.error(`[ifood-mcp] iFood rate limit (429) on ${bucket} requests; pausing them for ${Math.round(ms / 1000)}s`);
      return ms;
    };

    try {
      return await send();
    } catch (e) {
      const ms = on429(e);
      if (ms === undefined || !isRetryable(config.method, url) || ms > pacer.opts.maxWaitMs) throw e;
      try {
        return await send();
      } catch (e2) {
        if ((e2 as AxiosError).code === "ERR_RATE_LIMITED") throw e; // queue too long now: report the 429
        on429(e2);
        throw e2;
      }
    }
  };
}

/** Axios instance for every request to iFood. */
export const ifoodHttp = axios.create({
  timeout: 20_000,
  maxRedirects: 0,
  maxContentLength: MAX_RESPONSE_BYTES,
  maxBodyLength: 1024 * 1024,
  adapter: pacedAdapter(
    IFOOD_TRANSPORT === "browser" ? browserAdapter : axios.getAdapter(axios.defaults.adapter)
  ),
});

/* ------------------------------ input checks ------------------------------ */

export class ToolInputError extends Error {}

const SAFE_SEGMENT = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

/** Validate a value that will be placed in a URL path segment and encode it. */
export function safePathSegment(name: string, value: unknown): string {
  if (typeof value !== "string" && typeof value !== "number") {
    throw new ToolInputError(`Missing or invalid "${name}".`);
  }
  const s = String(value);
  if (!SAFE_SEGMENT.test(s)) {
    throw new ToolInputError(
      `Invalid "${name}": only letters, digits and . _ : - are allowed (max 128 chars).`
    );
  }
  return encodeURIComponent(s);
}

/* -------------------------------- redaction -------------------------------- */

const SECRET_KEY =
  /^(access_?token|refresh_?token|id_?token|authorization|password|secret_?key|access_?key|client_?secret|device_?payment_?secret|cvv|cvc|card_?number)$/i;

export const REDACTED = "[REDACTED]";

/** Key-based redaction for API payloads returned to the model. */
export function redactSecrets(value: unknown, depth = 0): unknown {
  if (depth > 64) return value;
  if (Array.isArray(value)) return value.map((v) => redactSecrets(v, depth + 1));
  if (!value || typeof value !== "object") return value;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    out[k] = SECRET_KEY.test(k) && v !== null && v !== "" ? REDACTED : redactSecrets(v, depth + 1);
  }
  return out;
}

/** Pattern-based redaction for free text (error messages, logs). */
export function redactSecretString(s: string): string {
  return s
    .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, "Bearer [REDACTED]")
    .replace(/eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+/g, "[REDACTED_JWT]");
}
