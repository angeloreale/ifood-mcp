/**
 * Paces requests to iFood so a chatty assistant doesn't trip iFood's rate
 * limit (HTTP 429), which blocks searches for a while.
 *
 *  - one request at a time, with a minimum gap between them (bigger for searches);
 *  - after a 429, the whole bucket cools down (Retry-After, or a default);
 *  - a read-only request that got a 429 is retried once after the cooldown;
 *    anything that changes state (cart, payment, checkout) is NEVER retried here;
 *  - a request that would wait too long in the queue fails fast with a clear
 *    message, instead of hanging until the client times out.
 */

export type PacerBucket = "search" | "default";

export type PacerOptions = {
  /** Minimum gap between two searches, ms. */
  searchGapMs: number;
  /** Minimum gap between any two requests, ms. */
  defaultGapMs: number;
  /** Cooldown after a 429 without Retry-After, ms. */
  cooldownMs: number;
  /** Longest a request may wait (queue + cooldown) before giving up, ms. */
  maxWaitMs: number;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
};

export class PacerBusyError extends Error {
  constructor(readonly waitSec: number) {
    super(
      `Too many iFood calls in a row: this one would wait ${waitSec}s in the queue, so it was not sent. Wait about ${waitSec}s, then make fewer searches, one at a time (no parallel calls).`
    );
  }
}

export class RequestPacer {
  private tail: Promise<void> = Promise.resolve();
  private lastAt = 0;
  private lastSearchAt = 0;
  private cooldownUntil: Record<PacerBucket, number> = { search: 0, default: 0 };
  private queuedUntil = 0;
  private readonly now: () => number;
  private readonly sleep: (ms: number) => Promise<void>;

  constructor(readonly opts: PacerOptions) {
    this.now = opts.now ?? Date.now;
    this.sleep = opts.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
  }

  /** When a request queued now could start, roughly (for the fail-fast check). */
  private earliestStart(bucket: PacerBucket): number {
    const t = this.now();
    const gap = bucket === "search" ? this.lastSearchAt + this.opts.searchGapMs : 0;
    return Math.max(t, this.queuedUntil, this.lastAt + this.opts.defaultGapMs, gap, this.cooldownUntil[bucket]);
  }

  /** Runs fn when its turn comes. Throws PacerBusyError if that would take longer than maxWaitMs. */
  async run<T>(bucket: PacerBucket, fn: () => Promise<T>): Promise<T> {
    const start = this.earliestStart(bucket);
    // Searches give up when the queue is long. Other calls (cart, payment, checkout)
    // always take their turn: the queue ahead of them is bounded by the searches'
    // limit. They only give up during a long 429 cooldown of their own bucket.
    const wait = bucket === "search" ? start - this.now() : this.cooldownLeftMs(bucket);
    if (wait > this.opts.maxWaitMs) throw new PacerBusyError(Math.ceil(wait / 1000));
    // Reserve our slot so the next caller's estimate includes us.
    this.queuedUntil = start + (bucket === "search" ? this.opts.searchGapMs : this.opts.defaultGapMs);

    const prev = this.tail;
    let release!: () => void;
    this.tail = new Promise<void>((r) => (release = r));
    try {
      await prev;
      for (;;) {
        const t = this.now();
        const ready = Math.max(
          this.lastAt + this.opts.defaultGapMs,
          bucket === "search" ? this.lastSearchAt + this.opts.searchGapMs : 0,
          this.cooldownUntil[bucket]
        );
        if (ready <= t) break;
        await this.sleep(ready - t);
      }
      this.lastAt = this.now();
      if (bucket === "search") this.lastSearchAt = this.lastAt;
      return await fn();
    } finally {
      release();
    }
  }

  /** iFood answered 429: hold this bucket for Retry-After (capped at 5 min) or the default cooldown. */
  rateLimited(bucket: PacerBucket, retryAfterSec?: number): number {
    const ms = retryAfterSec && retryAfterSec > 0 ? Math.min(retryAfterSec * 1000, 5 * 60_000) : this.opts.cooldownMs;
    const until = this.now() + ms;
    this.cooldownUntil[bucket] = Math.max(this.cooldownUntil[bucket], until);
    return ms;
  }

  cooldownLeftMs(bucket: PacerBucket): number {
    return Math.max(0, this.cooldownUntil[bucket] - this.now());
  }
}

/** Which bucket a request belongs to. */
export function bucketFor(url: string): PacerBucket {
  return /\/cardstack\/search|\/search\b|\/catalog\b/i.test(url) ? "search" : "default";
}

/** Safe to repeat automatically: reads only (GET, or the search POST, which reads). */
export function isRetryable(method: string | undefined, url: string): boolean {
  const m = (method ?? "get").toLowerCase();
  return m === "get" || m === "head" || (m === "post" && /\/cardstack\/search\/results/i.test(url));
}

export function parseRetryAfter(v: unknown): number | undefined {
  if (typeof v !== "string" && typeof v !== "number") return undefined;
  const s = String(v).trim();
  if (/^\d+$/.test(s)) return Number(s);
  const d = Date.parse(s);
  return Number.isFinite(d) ? Math.max(0, Math.ceil((d - Date.now()) / 1000)) : undefined;
}
