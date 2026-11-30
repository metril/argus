import { afterEach, describe, expect, it, vi } from 'vitest';
import { Backoff, apiBackoff, parseRetryAfter } from '../lib/backoff';
import { fetchExtLog } from '../lib/api';

const S = { argusUrl: 'https://argus.test', token: 't' };

afterEach(() => { apiBackoff.reset(); vi.unstubAllGlobals(); });

describe('Backoff', () => {
  it('parses seconds only', () => {
    expect(parseRetryAfter('7')).toBe(7);
    expect(parseRetryAfter(null)).toBeUndefined();
    expect(parseRetryAfter('Wed, 21 Oct 2026 07:28:00 GMT')).toBeUndefined();
  });
  it('waits out Retry-After, within bounds', () => {
    const b = new Backoff();
    expect(b.wait(0)).toBe(0);
    b.hit(10, 1000);
    expect(b.wait(1000)).toBe(10);
    expect(b.wait(6000)).toBe(5);
    expect(b.wait(11_000)).toBe(0);
    b.hit(undefined, 0);
    expect(b.wait(0)).toBe(30);
    b.hit(99_999, 0);
    expect(b.wait(0)).toBe(300);
  });
});

describe('call after a 429', () => {
  it('stops sending until Retry-After has passed', async () => {
    const f = vi.fn(async () => new Response('{}', { status: 429, headers: { 'retry-after': '12', 'content-type': 'application/json' } }));
    vi.stubGlobal('fetch', f);
    const first = await fetchExtLog(S, 'sid', 0);
    expect(first).toMatchObject({ ok: false, status: 429, retryAfter: 12 });
    for (let i = 0; i < 5; i++) expect(await fetchExtLog(S, 'sid', 0)).toMatchObject({ ok: false, status: 429 });
    expect(f).toHaveBeenCalledTimes(1);
  });
});
