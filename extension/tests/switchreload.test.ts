import { beforeEach, describe, expect, it, vi } from 'vitest';
import { SWITCH_PORT, SwitchReload } from '../lib/switchreload';

const ID = 'ext-id';
const BASE = 'chrome-extension://ext-id/';
const POPUP = { id: ID, url: `${BASE}popup.html` };

let urls: Record<number, string>;
let reload: ReturnType<typeof vi.fn>;
let sr: SwitchReload;

beforeEach(() => {
  urls = { 1: 'https://a.example/', 2: 'https://b.example/page', 3: 'https://c.example:8443/' };
  reload = vi.fn(async () => undefined);
  sr = new SwitchReload({
    get: async (id) => { if (!(id in urls)) throw new Error('No tab'); return { id, url: urls[id]! }; },
    reload: reload as never,
  }, ID, BASE);
});

/** A popup port: `close()` is the popup going away. */
function port(sender: { id?: string; url?: string } | undefined = POPUP, name = SWITCH_PORT) {
  const ls: (() => void)[] = [];
  return { name, sender, onDisconnect: { addListener: (f: () => void) => ls.push(f) }, disconnect: vi.fn(), close: () => ls.forEach((f) => f()) };
}
const flush = () => new Promise((r) => setTimeout(r, 0));
const changed = (tabId: number, host: string, sender = POPUP) => sr.handle({ type: 'switch-changed', tabId, host }, sender);

describe('reload when the popup closes', () => {
  it('reloads each changed tab once with bypassCache, however often it was changed', async () => {
    const p = port(); sr.onConnect(p);
    await changed(1, 'a.example'); await changed(1, 'a.example'); await changed(2, 'b.example');
    expect(reload).not.toHaveBeenCalled(); // only when the popup closes
    p.close(); await flush();
    expect(reload.mock.calls).toEqual([[1, { bypassCache: true }], [2, { bypassCache: true }]]);
    p.close(); await flush();
    expect(reload).toHaveBeenCalledTimes(2); // nothing is left pending
  });
  it('never reloads when nothing changed', async () => {
    const p = port(); sr.onConnect(p);
    p.close(); await flush();
    expect(reload).not.toHaveBeenCalled();
  });
  it('leaves a tab that closed alone, and still reloads the others', async () => {
    const p = port(); sr.onConnect(p);
    await changed(1, 'a.example'); await changed(9, 'gone.example');
    p.close(); await flush();
    expect(reload.mock.calls).toEqual([[1, { bypassCache: true }]]);
  });
  it('leaves a tab that went to another site alone (the change was for the old one)', async () => {
    const p = port(); sr.onConnect(p);
    await changed(1, 'a.example'); await changed(2, 'b.example');
    urls[1] = 'https://elsewhere.example/';
    p.close(); await flush();
    expect(reload.mock.calls).toEqual([[2, { bypassCache: true }]]);
  });
  it('a failing reload does not stop the others', async () => {
    reload.mockRejectedValueOnce(new Error('x'));
    const p = port(); sr.onConnect(p);
    await changed(1, 'a.example'); await changed(2, 'b.example');
    p.close(); await flush();
    expect(reload).toHaveBeenCalledTimes(2);
  });
});

describe('Reload now', () => {
  it('reloads that tab at once with bypassCache and does not reload it again when the popup closes', async () => {
    const p = port(); sr.onConnect(p);
    await changed(1, 'a.example'); await changed(2, 'b.example');
    expect(await sr.handle({ type: 'switch-reload', tabId: 1 }, POPUP)).toEqual({ ok: true });
    expect(reload.mock.calls).toEqual([[1, { bypassCache: true }]]);
    p.close(); await flush();
    expect(reload.mock.calls).toEqual([[1, { bypassCache: true }], [2, { bypassCache: true }]]);
  });
  it('does nothing for a tab that has no pending change', async () => {
    await sr.handle({ type: 'switch-reload', tabId: 1 }, POPUP);
    expect(reload).not.toHaveBeenCalled();
  });
});

describe('who may ask', () => {
  it.each([
    ['a content script of another page (same extension id)', { id: ID, url: 'https://evil.example/' }],
    ['another extension', { id: 'other', url: `${BASE}popup.html` }],
    ['no sender', undefined],
  ])('ignores %s', async (_n, sender) => {
    expect(sr.handle({ type: 'switch-changed', tabId: 1, host: 'a.example' }, sender as never)).toBeUndefined();
    expect(sr.has(1)).toBe(false);
    await changed(1, 'a.example'); // an extension page marks the tab...
    expect(sr.handle({ type: 'switch-reload', tabId: 1 }, sender as never)).toBeUndefined(); // ...which the others cannot reload
    expect(reload).not.toHaveBeenCalled();
    expect(sr.has(1)).toBe(true);
  });
  it('disconnects a port that is not an extension page, and ignores other ports and messages', async () => {
    const bad = port({ id: ID, url: 'https://evil.example/' });
    expect(sr.onConnect(bad)).toBe(true);
    expect(bad.disconnect).toHaveBeenCalled();
    const other = port(POPUP, 'logger');
    expect(sr.onConnect(other)).toBe(false);
    expect(other.disconnect).not.toHaveBeenCalled();
    expect(sr.handle({ type: 'tab-stats', tabId: 1 }, POPUP)).toBeUndefined();
    expect(sr.handle({ type: 'switch-changed' }, POPUP)).toBeUndefined(); // no tab id
  });
});
