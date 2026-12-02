import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fakeBrowser } from 'wxt/testing/fake-browser';
import { render } from 'preact';
import { act } from 'preact/test-utils';
import { clearCache } from '../lib/api';
import { emptyStats, type TabStats } from '../lib/stats';
import { App } from '../ui/popup';
import { settings } from '../ui/store';

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
const tick = () => act(async () => { await new Promise((r) => setTimeout(r, 0)); });
const cert = (issuer: string) => ({ verdict: 'valid', issuer: `CN=${issuer}`, not_after: '2099-01-01T00:00:00Z', ev: false });
const stat = (blocked: number, allowed: number, hosts: TabStats['hosts']): TabStats => ({ ...emptyStats(), blocked, allowed, hosts });

let root: HTMLElement;
let page: { id: number; url: string };
let tabStats: Record<number, TabStats>;
let exceptions: Set<string>;
let calls: { method: string; path: string }[];
let deferred: Record<string, (r: Response) => void>;
let hold: Set<string>;
let scopeless: boolean;
let extRules: string[];
let mx: { cells: Record<string, string>; saved: Record<string, string>; asked: string[] };

beforeEach(() => {
  (globalThis as any).browser = fakeBrowser;
  fakeBrowser.reset();
  clearCache();
  root = document.createElement('div');
  document.body.append(root);
  page = { id: 1, url: 'https://www.a.example/' };
  tabStats = { 1: stat(3, 5, { 'ads.a.example': { blocked: 3, allowed: 0 }, 'www.a.example': { blocked: 0, allowed: 5 } }) };
  exceptions = new Set();
  extRules = []; mx = { cells: {}, saved: {}, asked: [] }; calls = []; deferred = {}; hold = new Set(); scopeless = false;
  settings.value = { argusUrl: 'https://argus.lan', token: 'tok' };
  const b: any = fakeBrowser;
  b.tabs.query = async () => [{ id: page.id, url: page.url }];
  b.tabs.reload = vi.fn();
  b.runtime.sendMessage = async (m: { type: string; tabId?: number }) => {
    if (m.type === 'tab-stats') return { stats: tabStats[m.tabId!] };
    if (m.type === 'interception') return { route: 'argus' };
    if (m.type === 'ext-profile') return { ok: true, profile: '0', name: 'default', how: 'only' };
    return undefined;
  };
  vi.stubGlobal('close', vi.fn());
  vi.stubGlobal('fetch', (url: string, init?: RequestInit) => {
    const u = new URL(url);
    const path = u.pathname.replace('/api/v1', '');
    const method = init?.method ?? 'GET';
    calls.push({ method, path });
    if (path.startsWith('/certs/by-host/')) {
      const host = decodeURIComponent(path.split('/').pop()!);
      if (hold.has(host)) return new Promise<Response>((r) => { deferred[host] = r; });
      return Promise.resolve(json(200, cert(host.startsWith('www.a') ? 'A-CA' : 'B-CA')));
    }
    if (scopeless && (path.startsWith('/stats') || path.startsWith('/rules'))) return Promise.resolve(json(403, { error: { code: 'insufficient_scope' } }));
    if (path === '/stats/filter') return Promise.resolve(json(200, { total_requests: 12345, blocked_requests: 678, allowed_requests: 11667, lifetime_blocked: 900, lifetime_total: 20000, lifetime_by_category: { ads: 500, trackers: 300, social: 0, annoyances: 0, security: 0, other: 100 } }));
    if (path === '/stats/timeseries') return Promise.resolve(json(200, { range: 'd7', bucket_secs: 86400, points: [0, 1, 2].map((i) => ({ ts: 1_700_000_000 + i * 86400, requests: 10, blocked: i, by_category: { ads: i } })) }));
    if (path === '/ext/rules') {
      if (method === 'GET') return Promise.resolve(json(200, { site: u.searchParams.get('site'), rules: extRules.map((rule) => ({ rule, exclusive: true })) }));
      const b = JSON.parse(String(init?.body));
      const had = extRules.includes(b.rule);
      if (b.op === 'add' && !had) extRules.push(b.rule);
      if (b.op === 'remove') extRules = extRules.filter((r) => r !== b.rule);
      return Promise.resolve(json(200, { rule_count: extRules.length, changed: true }));
    }
    if (path.startsWith('/ext/matrix')) {
      const body = init?.body ? JSON.parse(String(init.body)) : undefined;
      const site = body?.site ?? u.searchParams.get('site') ?? '';
      const hosts: string[] = body?.hosts ?? (u.searchParams.get('hosts') ?? '').split(',').filter(Boolean);
      mx.asked.push(`${method} ${path} ${hosts.join(',')}`);
      if (method === 'PUT') {
        const k = `${body.src} ${body.dst} ${body.type}`;
        if (body.action) mx.cells[k] = body.action; else delete mx.cells[k];
      }
      if (path.endsWith('/commit')) mx.saved = { ...mx.cells };
      if (path.endsWith('/revert')) mx.cells = { ...mx.saved };
      const cell = (src: string, dst: string, type: string) => ({ ...(mx.cells[`${src} ${dst} ${type}`] ? { own: mx.cells[`${src} ${dst} ${type}`], effective: mx.cells[`${src} ${dst} ${type}`] } : {}) });
      const row = (host: string, type: string) => ({ host, type, global: cell('*', host, type), local: cell(site, host, type) });
      const rows = [...['*', '3p', 'image', '3p-script', '3p-frame', 'inline-script', '1p-script'].map((t) => row('*', t)), ...hosts.map((h) => row(h, '*'))];
      return Promise.resolve(json(200, { site, dirty: JSON.stringify(mx.cells) !== JSON.stringify(mx.saved), rows }));
    }
    const m = path.match(/^\/rules\/site-exceptions\/(.+)$/);
    if (m) {
      const site = decodeURIComponent(m[1]!);
      if (method === 'PUT') exceptions.add(site);
      if (method === 'DELETE') exceptions.delete(site);
      return Promise.resolve(json(200, method === 'GET' ? { site, disabled: exceptions.has(site) } : { sites: [...exceptions] }));
    }
    return Promise.resolve(json(404, {}));
  });
});
afterEach(() => { render(null, root); root.remove(); vi.unstubAllGlobals(); });

const mount = async () => { await fakeBrowser.storage.local.set({ argusUrl: 'https://argus.lan', token: 'tok' }); await act(async () => { render(<App />, root); }); await tick(); await tick(); };
const text = (id: string) => root.querySelector(`[data-testid="${id}"]`)?.textContent ?? '';

describe('popup stats', () => {
  it('shows the page count, share, domains and the proxy totals alongside the existing cards', async () => {
    await mount();
    expect(text('page-blocked')).toBe('3');
    expect(text('page-percent')).toBe('38% of 8 requests');
    expect(root.querySelector('[data-host="ads.a.example"]')?.textContent).toContain('3');
    expect(root.querySelector('[data-host="www.a.example"] td:nth-child(3)')?.textContent).toBe('5');
    expect(text('domains-summary')).toBe('1 of 2 domains blocked');
    expect(root.textContent).toContain('This browser');
    expect(root.textContent).toContain('A-CA');
    expect(root.querySelector('[data-testid="open-logger"]')).not.toBeNull();
  });

  it('shows lifetime totals, categories and a chart under the Statistics toggle', async () => {
    await mount();
    const stats = [...root.querySelectorAll<HTMLButtonElement>('.seg button')].find((b) => b.textContent === 'Statistics')!;
    await act(async () => { stats.click(); });
    await tick(); await tick();
    expect(text('global-blocked')).toBe('900');
    expect(text('global-total')).toBe('20,000');
    expect(root.querySelector('[data-cat="ads"]')?.textContent).toBe('500');
    expect(root.querySelector('[data-testid="chart"] path')?.getAttribute('d')).toMatch(/^M/);
    expect(root.querySelector('[data-testid="page-stats"]')).toBeNull();
  });
});

describe('per-site switch', () => {
  it('turns Argus off for the registrable domain with PUT, offers a reload, and back on with DELETE', async () => {
    await mount();
    const sw = root.querySelector<HTMLButtonElement>('[role=switch][aria-label="Argus on a.example"]')!;
    expect(sw.getAttribute('aria-checked')).toBe('true');
    await act(async () => { sw.click(); }); await tick();
    expect(calls).toContainEqual({ method: 'PUT', path: '/rules/site-exceptions/a.example' });
    expect(exceptions.has('a.example')).toBe(true);
    expect(sw.getAttribute('aria-checked')).toBe('false');
    const reload = [...root.querySelectorAll('button')].find((x) => x.textContent === 'Reload this page')!;
    await act(async () => { reload.click(); });
    expect((fakeBrowser.tabs as any).reload).toHaveBeenCalledWith(1);
    await act(async () => { sw.click(); }); await tick();
    expect(calls).toContainEqual({ method: 'DELETE', path: '/rules/site-exceptions/a.example' });
    expect(sw.getAttribute('aria-checked')).toBe('true');
  });
  it('reflects an exception that already exists', async () => {
    exceptions.add('a.example');
    await mount();
    expect(root.querySelector('[role=switch]')!.getAttribute('aria-checked')).toBe('false');
  });
  it('asks to sign in again when the token predates the scopes', async () => {
    scopeless = true;
    await mount();
    expect(root.textContent).toContain('Sign in again to enable page stats and the site switch');
    expect(root.querySelector('[role=switch]')).toBeNull();
  });
});

describe('userscript commands while Argus is off for the tab', () => {
  const NOTE = 'Switch Argus on and reload this page to use its commands.';
  it('shows the note and no command buttons, and lists commands again once it is on', async () => {
    let on = false;
    const b: any = fakeBrowser;
    b.scripting = { executeScript: async () => [{ result: 'mdoc1' }] };
    const base = b.runtime.sendMessage;
    b.runtime.sendMessage = async (m: { type: string }) => {
      if (m.type === 'interception') return { route: 'argus', on };
      if (m.type === 'bridge-status') return { connected: true, sid: 'sid' };
      return base(m);
    };
    const fetch0 = (globalThis as any).fetch;
    vi.stubGlobal('fetch', (url: string, init?: RequestInit) => {
      if (new URL(url).pathname.endsWith('/ext/menu')) {
        return Promise.resolve(json(200, { commands: [{ script: 's', script_name: 'S', cmd: 'c', name: 'Do it', auto_close: false }], grants: [] }));
      }
      return fetch0(url, init);
    });
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    try {
      await mount();
      for (let i = 0; i < 5; i++) await tick();
      expect(root.textContent).toContain(NOTE);
      expect(root.textContent).not.toContain('Do it');
      on = true;
      await act(async () => { vi.advanceTimersByTime(2100); });
      for (let i = 0; i < 5; i++) await tick();
      expect(root.textContent).not.toContain(NOTE);
      expect(root.textContent).toContain('Do it');
    } finally { vi.useRealTimers(); }
  });
});

describe('following the active tab', () => {
  it('re-derives the site, cert and stats when the tab navigates, and drops a stale lookup', async () => {
    hold.add('www.a.example');
    await mount();
    // Navigate before page A's certificate lookup answers.
    tabStats[1] = stat(7, 1, { 'trk.b.example': { blocked: 7, allowed: 0 }, 'www.b.example': { blocked: 0, allowed: 1 } });
    page.url = 'https://www.b.example/';
    await act(async () => { (fakeBrowser.tabs.onUpdated as any).trigger(1, { url: page.url, status: 'loading' }, { id: 1, url: page.url }); });
    await tick(); await tick();
    expect(root.querySelector('.host')?.textContent).toBe('www.b.example');
    expect(root.textContent).toContain('B-CA');
    expect(text('page-blocked')).toBe('7');
    expect(root.querySelector('[data-host="trk.b.example"]')).not.toBeNull();
    expect(root.querySelector('[data-host="ads.a.example"]')).toBeNull();
    expect(root.querySelector('[role=switch]')?.getAttribute('aria-label')).toBe('Argus on b.example');
    // The late answer for page A must not overwrite page B.
    await act(async () => { deferred['www.a.example']!(json(200, cert('A-CA'))); });
    await tick();
    expect(root.textContent).toContain('B-CA');
    expect(root.textContent).not.toContain('A-CA');
  });
  it('also follows a switch to another tab', async () => {
    await mount();
    expect(root.querySelector('.host')?.textContent).toBe('www.a.example');
    page = { id: 2, url: 'https://www.b.example/' };
    tabStats[2] = stat(1, 0, { 'x.b.example': { blocked: 1, allowed: 0 } });
    await act(async () => { (fakeBrowser.tabs.onActivated as any).trigger({ tabId: 2, windowId: 1 }); });
    await tick(); await tick();
    expect(root.querySelector('.host')?.textContent).toBe('www.b.example');
    expect(text('page-blocked')).toBe('1');
  });
});

describe('dynamic rules matrix and site rules', () => {
  beforeEach(() => { tabStats[1] = stat(4, 2, { 'ads.t.example': { blocked: 4, allowed: 0 }, 'cdn.u.example': { blocked: 0, allowed: 2 }, 'www.a.example': { blocked: 0, allowed: 0 } }); });
  const mountMatrix = async () => { await mount(); await tick(); await tick(); };
  const cellOf = (row: string, col: string) => root.querySelector<HTMLButtonElement>(`[data-host="${row}"] [data-col="${col}"], [data-row="${row}"] [data-col="${col}"]`)!;

  it('lists the types and the third-party hosts, with both columns', async () => {
    mx.cells = { 'a.example ads.t.example *': 'block', '* * 3p-script': 'allow' };
    await mountMatrix();
    expect(root.querySelector('[data-testid="matrix"]')).not.toBeNull();
    expect(cellOf('ads.t.example', 'local').dataset.action).toBe('block');
    expect(cellOf('ads.t.example', 'global').dataset.action).toBe('none');
    expect(cellOf('3p-script', 'global').dataset.action).toBe('allow');
    // only third parties are rows
    expect(root.querySelector('[data-testid="matrix"] [data-host="www.a.example"]')).toBeNull();
    expect(mx.asked.at(-1)).toContain('ads.t.example,cdn.u.example');
  });

  it('a click cycles block, allow, noop and clears; the padlock commits', async () => {
    await mountMatrix();
    const seen: (string | undefined)[] = [];
    for (let i = 0; i < 4; i++) {
      await act(async () => { cellOf('cdn.u.example', 'local').click(); }); await tick(); await tick();
      seen.push(cellOf('cdn.u.example', 'local').dataset.action);
    }
    expect(seen).toEqual(['block', 'allow', 'noop', 'none']);
    await act(async () => { cellOf('3p', 'global').click(); }); await tick();
    expect(mx.cells).toEqual({ '* * 3p': 'block' });
    const lock = root.querySelector<HTMLButtonElement>('[data-testid="matrix-lock"]')!;
    expect(lock.disabled).toBe(false);
    await act(async () => { lock.click(); }); await tick();
    expect(mx.saved).toEqual({ '* * 3p': 'block' });
    expect(root.querySelector<HTMLButtonElement>('[data-testid="matrix-lock"]')!.disabled).toBe(true);
    // revert drops an edit that was not committed
    await act(async () => { cellOf('cdn.u.example', 'local').click(); }); await tick();
    await act(async () => { root.querySelector<HTMLButtonElement>('[data-testid="matrix-revert"]')!.click(); }); await tick();
    expect(cellOf('cdn.u.example', 'local').dataset.action).toBe('none');
    expect(cellOf('3p', 'global').dataset.action).toBe('block');
  });

  it('lists the site rules, removes one, and resets all', async () => {
    extRules = ['a.example##.promo', '||ads.t.example^$domain=a.example'];
    await mount();
    expect(root.querySelector('[data-testid="site-rules"]')?.textContent).toContain('a.example##.promo');
    await act(async () => { root.querySelector<HTMLButtonElement>('[aria-label="Remove a.example##.promo"]')!.click(); }); await tick();
    expect(extRules).toEqual(['||ads.t.example^$domain=a.example']);
    await act(async () => { root.querySelector<HTMLButtonElement>('[data-testid="reset-site"]')!.click(); });
    expect(extRules.length).toBe(1);
    await act(async () => { root.querySelector<HTMLButtonElement>('[data-testid="reset-yes"]')!.click(); }); await tick(); await tick();
    expect(extRules).toEqual([]);
    expect(root.querySelector('[data-testid="site-rules"]')).toBeNull();
  });

  it('arms the picker for the active tab', async () => {
    const sent: any[] = [];
    (fakeBrowser.runtime as any).sendMessage = async (m: any) => { sent.push(m); return m.type === 'picker-arm' ? { ok: true } : m.type === 'tab-stats' ? { stats: tabStats[1] } : m.type === 'interception' ? { route: 'argus' } : undefined; };
    await mount();
    await act(async () => { root.querySelector<HTMLButtonElement>('[data-testid="pick"]')!.click(); }); await tick();
    expect(sent).toContainEqual({ type: 'picker-arm', tabId: 1, mode: 'picker' });
  });
});

describe('popup layout', () => {
  it('has a full-width Actions | Statistics control, the switch in the site card header, and a 2x2 grid of actions', async () => {
    await mount();
    const seg = root.querySelector('.seg.wide[role=radiogroup]')!;
    expect([...seg.querySelectorAll('[role=radio]')].map((b) => [b.textContent, b.getAttribute('aria-checked')])).toEqual([['Actions', 'true'], ['Statistics', 'false']]);
    expect(root.querySelector('.card .phd [role=switch][aria-label="Argus on a.example"]')).not.toBeNull();
    expect([...root.querySelectorAll('.pgrid > button')].map((b) => b.textContent)).toEqual(['Open logger', 'Cookies', 'Block an element', 'Zap elements']);
    // The row a later slice adds ("Don't decrypt this site") goes in the slot right under the grid.
    expect(root.querySelector('.pgrid')!.nextElementSibling?.getAttribute('data-testid')).toBe('actions-slot');
  });

  it('Cookies opens the cookie manager for the active tab, Open logger the logger', async () => {
    await mount();
    const create = vi.fn(async () => ({}));
    (fakeBrowser.tabs as any).create = create;
    await act(async () => { root.querySelector<HTMLButtonElement>('[data-testid=open-cookies]')!.click(); });
    expect(create).toHaveBeenCalledWith({ url: expect.stringMatching(/\/cookies\.html#tab=1$/) });
    await act(async () => { root.querySelector<HTMLButtonElement>('[data-testid=open-logger]')!.click(); });
    expect(create).toHaveBeenCalledWith({ url: expect.stringMatching(/\/logger\.html#tab=1$/) });
  });

  it('arrow keys move through the view control', async () => {
    await mount();
    const first = root.querySelector<HTMLButtonElement>('[role=radio][aria-checked=true]')!;
    await act(async () => { first.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true })); });
    await tick(); await tick();
    expect(root.querySelector('[role=radio][aria-checked=true]')!.textContent).toBe('Statistics');
    expect(text('global-stats')).toContain('Since install');
  });
});
