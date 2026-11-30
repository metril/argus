import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fakeBrowser } from 'wxt/testing/fake-browser';
import { render } from 'preact';
import { act } from 'preact/test-utils';
import { clearCache, type SwitchKind } from '../lib/api';
import { emptyStats } from '../lib/stats';
import { App } from '../ui/popup';
import { settings } from '../ui/store';

const json = (status: number, body: unknown, extra: Record<string, unknown> = {}) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' }, ...extra });
const err = (status: number, code: string, message = code) => json(status, { error: { code, message } });
const tick = () => act(async () => { await new Promise((r) => setTimeout(r, 0)); });
const KINDS: SwitchKind[] = ['no-popups', 'no-cosmetic-filtering', 'no-remote-fonts', 'no-large-media', 'no-csp-reports', 'no-scripting'];

let root: HTMLElement;
let url: string;
let calls: { method: string; path: string; profile: string | null; body?: unknown }[];
let messages: { type: string; tabId?: number; host?: string }[];
/** What the background answers about large media on the page. */
let lm: { count: number; all: boolean; allOk: boolean };
let lmCalls: string[];
/** What the profile lookup answers. */
let profileReply: unknown;
/** The host's own entries, and what its parents decide (`from`). */
let own: Partial<Record<SwitchKind, boolean>>;
let inherited: Partial<Record<SwitchKind, { on: boolean; from: string }>>;
let inert: string | undefined;
let refuse: { get?: Response; put?: Response; del?: Response };
let bypassed: boolean;
let siteOff: boolean;
let held: ((r: Response) => void) | undefined;
let heldPut: ((r: Response) => void) | undefined;

const view = (host: string) => ({
  site: host,
  switches: KINDS.map((k) => {
    const o = own[k]; const i = inherited[k];
    return { switch: k, on: o ?? i?.on ?? false, explicit: o ?? null, source: o !== undefined ? host : i?.from ?? null, inert: k === 'no-popups' && inert ? inert : null };
  }),
});

beforeEach(() => {
  (globalThis as any).browser = fakeBrowser;
  fakeBrowser.reset(); clearCache();
  root = document.createElement('div'); document.body.append(root);
  url = 'https://www.a.example/page';
  lm = { count: 0, all: false, allOk: true }; lmCalls = [];
  calls = []; messages = []; own = {}; inherited = {}; inert = undefined; refuse = {}; bypassed = false; siteOff = false; held = undefined; heldPut = undefined;
  profileReply = { ok: true, profile: '3', name: 'Kids', how: 'seen' };
  settings.value = { argusUrl: 'https://argus.lan', token: 'tok' };
  const b: any = fakeBrowser;
  b.tabs.query = async () => [{ id: 7, url }];
  b.tabs.reload = vi.fn();
  b.runtime.sendMessage = async (m: { type: string; tabId?: number; host?: string }) => {
    if (m.type === 'tab-stats') return { stats: emptyStats() };
    if (m.type === 'interception') return { route: 'argus' };
    if (m.type === 'ext-profile') return profileReply;
    if (m.type === 'switch-changed' || m.type === 'switch-reload') { messages.push(m); return { ok: true }; }
    if (m.type === 'lm-state') { lmCalls.push(`state ${m.tabId}`); return { count: lm.count, all: lm.all }; }
    if (m.type === 'lm-all') { lmCalls.push(`all ${m.tabId}`); return { ok: lm.allOk }; }
    return undefined;
  };
  vi.stubGlobal('close', vi.fn());
  vi.stubGlobal('fetch', (u: string, init?: RequestInit) => {
    const x = new URL(u);
    const path = x.pathname.replace('/api/v1', '');
    const method = init?.method ?? 'GET';
    const sw = path.match(/^\/my-rules\/switches\/site\/([^/]+)(?:\/([^/]+))?$/);
    if (sw) {
      const host = decodeURIComponent(sw[1]!); const kind = sw[2] as SwitchKind | undefined;
      calls.push({ method, path: decodeURIComponent(path), profile: x.searchParams.get('profile'), ...(init?.body ? { body: JSON.parse(String(init.body)) } : {}) });
      if (method === 'GET') return held !== undefined ? new Promise<Response>((r) => { held = r; }) : Promise.resolve(refuse.get ?? json(200, view(host)));
      if (method === 'PUT') { if (refuse.put) return Promise.resolve(refuse.put); own[kind!] = JSON.parse(String(init!.body)).on; }
      if (method === 'DELETE') { if (refuse.del) return Promise.resolve(refuse.del); delete own[kind!]; }
      return Promise.resolve(json(200, view(host)));
    }
    if (path.startsWith('/bypass/sites/')) return Promise.resolve(json(200, { host: 'x', bypassed, mode: null, source: bypassed ? 'manual' : 'none', name: null, removable: false, ev_auto_tunnel: true }));
    if (path.startsWith('/rules/site-exceptions/')) {
      calls.push({ method, path, profile: x.searchParams.get('profile') });
      if (method === 'PUT' && heldPut !== undefined) return new Promise<Response>((r) => { heldPut = r; });
      return Promise.resolve(json(200, method === 'GET' ? { site: 'a.example', disabled: siteOff } : { sites: [] }));
    }
    if (path.startsWith('/certs/by-host/')) return Promise.resolve(json(200, { verdict: 'valid', issuer: 'CN=CA', not_after: '2099-01-01T00:00:00Z', ev: false }));
    return Promise.resolve(json(404, {}));
  });
});
afterEach(() => { render(null, root); root.remove(); vi.unstubAllGlobals(); });

const mount = async () => { await fakeBrowser.storage.local.set({ argusUrl: 'https://argus.lan', token: 'tok' }); await act(async () => { render(<App />, root); }); await tick(); await tick(); };
const q = (id: string) => root.querySelector<HTMLElement>(`[data-testid="${id}"]`);
const text = (id: string) => q(id)?.textContent ?? '';
const swBtn = (kind: SwitchKind) => q(`sw-${kind}`)!.querySelector<HTMLButtonElement>('button[role="switch"]')!;
const flip = async (kind: SwitchKind) => { await act(async () => { swBtn(kind).click(); }); await tick(); await tick(); };
const writes = () => calls.filter((c) => c.method !== 'GET' && c.path.includes('/my-rules/')).map((c) => `${c.method} ${c.path.split('/').slice(-2).join('/')} ${c.profile}${c.body ? ' ' + JSON.stringify(c.body) : ''}`);

describe('switches section', () => {
  it('shows the five switches of the exact host, in uBO order, with their state; no-csp-reports stays out', async () => {
    own = { 'no-scripting': true };
    await mount();
    expect(text('switches')).toContain('Switches for www.a.example');
    expect([...root.querySelectorAll('[data-testid^="sw-no-"]')].map((e) => e.getAttribute('data-testid'))).toEqual(['sw-no-popups', 'sw-no-large-media', 'sw-no-cosmetic-filtering', 'sw-no-remote-fonts', 'sw-no-scripting']);
    expect(swBtn('no-scripting').getAttribute('aria-checked')).toBe('true');
    expect(swBtn('no-popups').getAttribute('aria-checked')).toBe('false');
    // read for the device's profile and the exact host (never the registrable domain)
    expect(calls.find((c) => c.method === 'GET' && c.path.includes('/my-rules/'))).toMatchObject({ path: '/my-rules/switches/site/www.a.example', profile: '3' });
  });
  it('sits under the actions slot (the Don\'t decrypt row)', async () => {
    await mount();
    const slot = q('actions-slot')!;
    expect(slot.compareDocumentPosition(q('switches')!) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });
  it('names where an inherited state comes from', async () => {
    inherited = { 'no-remote-fonts': { on: true, from: 'a.example' }, 'no-popups': { on: true, from: '*' } };
    await mount();
    expect(swBtn('no-remote-fonts').getAttribute('aria-checked')).toBe('true');
    expect(text('sw-from-no-remote-fonts')).toBe('from a.example');
    expect(text('sw-from-no-popups')).toBe('from all sites');
    expect(q('sw-from-no-scripting')).toBeNull();
  });
  it('shows the inert text of no-popups when the server sends one', async () => {
    inert = 'Close pop-ups is off in Settings, so this switch does nothing';
    await mount();
    expect(text('sw-inert')).toBe(inert);
  });
  it('is hidden for pages without a host (about:, file:, view-source:, IPv6 literals), keeps working for an IPv4 host and a port', async () => {
    for (const u of ['about:blank', 'file:///tmp/a.html', 'view-source:https://a.example/', 'http://[::1]:8080/']) {
      url = u; render(null, root); await mount();
      expect(q('switches'), u).toBeNull();
    }
    url = 'http://192.168.1.5:3000/'; render(null, root); await mount();
    expect(text('switches')).toContain('Switches for 192.168.1.5');
    expect(calls.at(-1)!.path).toBe('/my-rules/switches/site/192.168.1.5');
  });
});

describe('toggling', () => {
  it('sets an entry at the host with PUT in the device\'s profile, then tells the background and offers a reload', async () => {
    await mount();
    await flip('no-scripting');
    expect(writes()).toEqual(['PUT www.a.example/no-scripting 3 {"on":true}']);
    expect(swBtn('no-scripting').getAttribute('aria-checked')).toBe('true');
    expect(messages).toEqual([{ type: 'switch-changed', tabId: 7, host: 'www.a.example', popup: expect.any(String) }]);
    expect(text('sw-saved')).toContain('the page reloads when you close this');
    // nothing is reloaded by the popup itself
    expect((fakeBrowser as any).tabs.reload).not.toHaveBeenCalled();
  });
  it('removes the host\'s own entry when that restores the wanted state', async () => {
    own = { 'no-scripting': true };
    await mount();
    await flip('no-scripting');
    expect(writes()).toEqual(['DELETE www.a.example/no-scripting 3']);
    expect(swBtn('no-scripting').getAttribute('aria-checked')).toBe('false');
  });
  it('writes an explicit off over an inherited on: delete, then PUT false', async () => {
    own = { 'no-popups': true }; inherited = { 'no-popups': { on: true, from: '*' } };
    await mount();
    await flip('no-popups');
    expect(writes()).toEqual(['DELETE www.a.example/no-popups 3', 'PUT www.a.example/no-popups 3 {"on":false}']);
    expect(swBtn('no-popups').getAttribute('aria-checked')).toBe('false');
    expect(messages).toHaveLength(1);
  });
  it('Reload now asks the background to reload this tab and closes the popup', async () => {
    await mount(); await flip('no-scripting');
    await act(async () => { q('sw-reload')!.click(); }); await tick();
    expect(messages.at(-1)).toEqual({ type: 'switch-reload', tabId: 7, popup: expect.any(String) });
    expect(window.close).toHaveBeenCalled();
  });
  it('opens a port for the background, closed with the popup', async () => {
    const connect = vi.fn(() => ({ disconnect: vi.fn(), onDisconnect: { addListener: vi.fn() } }));
    (fakeBrowser as any).runtime.connect = connect;
    await mount();
    expect(connect).toHaveBeenCalledWith({ name: expect.stringMatching(/^popup-switches:.+/) });
  });
  it('a refused host is "Only the dashboard can set this"; too many sites shows the server\'s text; the state stays', async () => {
    await mount();
    refuse.put = err(403, 'authorization_failed', "'com' covers a public suffix");
    await flip('no-scripting');
    expect(text('sw-note')).toBe('Only the dashboard can set this.');
    expect(swBtn('no-scripting').getAttribute('aria-checked')).toBe('false');
    expect(messages).toEqual([]); expect(q('sw-saved')).toBeNull();
    refuse.put = err(413, 'payload_too_large', 'Too many sites have switches (limit 5000)');
    await flip('no-scripting');
    expect(text('sw-note')).toBe('Too many sites have switches (limit 5000)');
  });
  it('when the write after the removal fails, reads the state again and shows it', async () => {
    own = { 'no-popups': true }; inherited = { 'no-popups': { on: true, from: '*' } };
    await mount();
    expect(text('sw-no-popups')).not.toContain('from all sites'); // its own entry decides
    refuse.put = err(500, 'internal', 'boom');
    await flip('no-popups');
    // the DELETE went through, the PUT did not, and the card shows what the server now has
    expect(calls.filter((c) => c.path.includes('/my-rules/')).map((c) => c.method).slice(-3)).toEqual(['DELETE', 'PUT', 'GET']);
    expect(text('sw-no-popups')).toContain('from all sites');
    expect(swBtn('no-popups').getAttribute('aria-checked')).toBe('true');
    expect(text('sw-note')).toBe('boom');
    expect(messages).toHaveLength(1); // something did change, so the page still reloads
  });
  it('when the write after the removal fails and the state cannot be read back either, the page still reloads', async () => {
    own = { 'no-popups': true }; inherited = { 'no-popups': { on: true, from: '*' } };
    await mount();
    refuse.put = err(500, 'internal', 'boom');
    refuse.get = json(500, {});
    await flip('no-popups');
    // the entry was deleted: the site's switches changed whatever the card can show now
    expect(own['no-popups']).toBeUndefined();
    expect(messages).toEqual([{ type: 'switch-changed', tabId: 7, host: 'www.a.example', popup: expect.any(String) }]);
    expect(q('sw-error')).not.toBeNull();
  });
  it('a second flip while one is running is ignored', async () => {
    await mount();
    await act(async () => { swBtn('no-scripting').click(); swBtn('no-scripting').click(); });
    await tick(); await tick();
    expect(writes()).toHaveLength(1);
  });
});

describe('states that block or explain', () => {
  it('an unknown profile disables the toggles, says why, and links to the dashboard', async () => {
    profileReply = { ok: true, profile: null, name: null, how: 'ambiguous' };
    await mount();
    expect(text('sw-unknown')).toContain("can't tell which profile");
    expect(q('sw-unknown')!.querySelector('a')!.getAttribute('href')).toBe('https://argus.lan');
    expect(swBtn('no-scripting').disabled).toBe(true);
    expect(calls.filter((c) => c.path.includes('/my-rules/'))).toEqual([]); // nothing read or written for a guess
  });
  it('an unanswered profile lookup is the same as an unknown one', async () => {
    profileReply = undefined;
    await mount();
    expect(q('sw-unknown')).not.toBeNull();
    expect(calls.filter((c) => c.path.includes('/my-rules/'))).toEqual([]);
  });
  it('a profile the token may not use shows the restricted note, never the toggles', async () => {
    await mount();
    refuse.get = err(403, 'profile_forbidden', 'no');
    render(null, root); await mount();
    expect(q('sw-restricted')).not.toBeNull();
    expect(q('sw-no-scripting')).toBeNull();
  });
  it('an old token without the scope gets the sign-in-again note and the page-wide notice', async () => {
    refuse.get = err(403, 'insufficient_scope', 'scope');
    await mount();
    expect(q('sw-scope')).not.toBeNull();
    expect(root.textContent).toContain('Sign in again to enable page stats');
  });
  it('a failed read offers a retry that reads again', async () => {
    refuse.get = json(500, {});
    await mount();
    expect(q('sw-error')).not.toBeNull();
    refuse = {};
    await act(async () => { q('sw-error')!.querySelector('button')!.click(); }); await tick(); await tick();
    expect(q('sw-error')).toBeNull();
    expect(swBtn('no-scripting')).toBeTruthy();
  });
  it('greys the toggles on a site Argus does not decrypt', async () => {
    bypassed = true;
    await mount();
    expect(text('sw-inactive')).toBe("Argus doesn't decrypt this site, so switches have no effect.");
    expect(swBtn('no-scripting').disabled).toBe(true);
  });
  it('greys the toggles on a site Argus is off for', async () => {
    siteOff = true;
    await mount();
    expect(text('sw-inactive')).toContain('Argus is off for this site');
    expect(swBtn('no-scripting').disabled).toBe(true);
  });
  it('a response for a site the tab already left is dropped', async () => {
    held = () => undefined; // the first read never answers
    await mount();
    held = undefined;
    url = 'https://other.example/';
    (fakeBrowser as any).tabs.query = async () => [{ id: 7, url }];
    render(null, root); await mount();
    expect(text('switches')).toContain('Switches for other.example');
    expect(swBtn('no-scripting').getAttribute('aria-checked')).toBe('false');
  });
});

describe('Argus on this site follows the device\'s profile', () => {
  it('reads and writes the exception in that profile', async () => {
    await mount();
    await act(async () => { q('site-switch')!.querySelector<HTMLElement>('button[role="switch"]')!.click(); }); await tick(); await tick();
    const ex = calls.filter((c) => c.path.startsWith('/rules/site-exceptions/'));
    expect(ex.map((c) => `${c.method} ${c.profile}`)).toEqual(['GET 3', 'PUT 3']);
  });
  it('drops the answer of a write that finishes after the tab moved to another site', async () => {
    await mount();
    heldPut = () => undefined; // the PUT does not answer yet
    await act(async () => { q('site-switch')!.querySelector<HTMLElement>('button[role="switch"]')!.click(); }); await tick();
    url = 'https://other.example/';
    (fakeBrowser as any).tabs.query = async () => [{ id: 7, url }];
    await act(async () => { (fakeBrowser as any).tabs.onUpdated.trigger(7, { url }, { id: 7, url }); }); await tick(); await tick();
    expect(text('site-switch')).toBeTruthy();
    const late = heldPut as unknown as (r: Response) => void;
    heldPut = undefined;
    await act(async () => { late(json(200, { sites: ['a.example'] })); }); await tick(); await tick();
    // the new site is not shown as changed or off
    expect(q('site-switch')!.querySelector('button[role="switch"]')!.getAttribute('aria-checked')).toBe('true');
    expect(root.textContent).not.toContain('Reload this page');
  });
  it('shows no switch (and changes nothing) while the profile cannot be told', async () => {
    profileReply = { ok: true, profile: null, name: null, how: 'unknown' };
    await mount();
    expect(q('site-switch')).toBeNull();
    expect(calls.filter((c) => c.path.startsWith('/rules/site-exceptions/'))).toEqual([]);
  });
});

describe('large media', () => {
  it('turning no-large-media on queues the reload like every switch (the proxy then holds large media back on the reloaded page)', async () => {
    await mount();
    await flip('no-large-media');
    expect(writes()).toEqual(['PUT www.a.example/no-large-media 3 {"on":true}']);
    expect(messages).toEqual([{ type: 'switch-changed', tabId: 7, host: 'www.a.example', popup: expect.any(String) }]);
    expect(text('sw-saved')).toContain('the page reloads when you close this');
  });
  it('shows nothing about the page while the switch is off, and asks nothing', async () => {
    await mount();
    expect(q('lm-count')).toBeNull(); expect(q('lm-all')).toBeNull();
    expect(lmCalls).toEqual([]);
  });
  it('shows how many files were held back and "Load all on this page" while the switch is on', async () => {
    own = { 'no-large-media': true }; lm.count = 3;
    await mount();
    expect(text('lm-count')).toBe('3 files held back on this page.');
    expect(lmCalls).toContain('state 7');
    expect(q('lm-all')).not.toBeNull();
    lm.count = 1;
    await act(async () => { await new Promise((r) => setTimeout(r, 2100)); });
    expect(text('lm-count')).toBe('1 file held back on this page.');
  });
  it('shows no button when nothing was held back', async () => {
    own = { 'no-large-media': true }; lm.count = 0;
    await mount();
    expect(q('lm-count')).toBeNull(); expect(q('lm-all')).toBeNull();
  });
  it('"Load all on this page" asks the background for this tab and then says it is on', async () => {
    own = { 'no-large-media': true }; lm.count = 2;
    await mount();
    await act(async () => { q('lm-all')!.click(); }); await tick(); await tick();
    expect(lmCalls).toContain('all 7');
    expect(q('lm-all')).toBeNull();
    expect(text('lm-all-on')).toBe('Large media loads on this page.');
    expect(q('lm-count')).toBeNull();
  });
  it('a refused "Load all" keeps the button and says so', async () => {
    own = { 'no-large-media': true }; lm.count = 2; lm.allOk = false;
    await mount();
    await act(async () => { q('lm-all')!.click(); }); await tick(); await tick();
    expect(q('lm-all')).not.toBeNull();
    expect(text('lm-failed')).toContain('Could not load them');
  });
  it('is shown as already on when "Load all" was pressed before', async () => {
    own = { 'no-large-media': true }; lm.count = 0; lm.all = true;
    await mount();
    expect(text('lm-all-on')).toBe('Large media loads on this page.');
  });
  it('the button is off where Argus does not filter the site', async () => {
    own = { 'no-large-media': true }; lm.count = 2; siteOff = true;
    await mount();
    expect(q('lm-all')!.hasAttribute('disabled')).toBe(true);
  });
});
