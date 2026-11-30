/**
 * After a 429 the proxy says when to come back (`Retry-After`, seconds) and which bucket refused
 * (`X-RateLimit-Scope`): until then, send nothing. Only the token's own limit (`principal`), the
 * server-wide one (`global`) or an unnamed one holds the calls; an address or login-attempt limit
 * (`ip`, `auth`) does not govern an authenticated token.
 */
const DEFAULT_S = 30;
const MAX_S = 300;

/** Whole seconds from a `Retry-After` value; undefined for a missing, date or nonsense value. */
export function parseRetryAfter(v: string | null | undefined): number | undefined {
  if (v === null || v === undefined || !/^\s*\d+\s*$/.test(v)) return undefined;
  return Number(v);
}

export class Backoff {
  private until = 0;
  /** A 429 from bucket `scope` arrived: pause for `retryAfterS` (default 30 s, at least 1 s, at most 5 min). */
  hit(scope: string | null | undefined, retryAfterS: number | undefined, now: number): void {
    if (scope === 'ip' || scope === 'auth') return;
    const s = Math.min(Math.max(retryAfterS ?? DEFAULT_S, 1), MAX_S);
    this.until = Math.max(this.until, now + s * 1000);
  }
  /** Whole seconds still to wait (0: free to send). */
  wait(now: number): number {
    return now < this.until ? Math.ceil((this.until - now) / 1000) : 0;
  }
  reset(): void { this.until = 0; }
}

/** The one the API calls share. */
export const apiBackoff = new Backoff();
