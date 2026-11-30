import { beforeEach, describe, expect, it, vi } from 'vitest';
import { SWITCH_PORT, SwitchReload } from '../lib/switchreload';

import { holdSwitchPort, type Pending, type PendingStore } from '../lib/switchreload';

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
function port(sender: { id?: string; url?: string } | undefined = POPUP, name = `${SWITCH_PORT}:A`) {
  const ls: (() => void)[] = [];
  return { name, sender, onDisconnect: { addListener: (f: () => void) => ls.push(f) }, disconnect: vi.fn(), close: () => ls.forEach((f) => f()) };
}
const flush = () => new Promise((r) => setTimeout(r, 0));
const changed = (tabId: number, host: string, sender = POPUP, popup = 'A') => sr.handle({ type: 'switch-changed', tabId, host, popup }, sender);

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
    expect(await sr.handle({ type: 'switch-reload', tabId: 1, popup: 'A' }, POPUP)).toEqual({ ok: true });
    expect(reload.mock.calls).toEqual([[1, { bypassCache: true }]]);
    p.close(); await flush();
    expect(reload.mock.calls).toEqual([[1, { bypassCache: true }], [2, { bypassCache: true }]]);
  });
  it('does nothing for a tab that has no pending change', async () => {
    await sr.handle({ type: 'switch-reload', tabId: 1, popup: 'A' }, POPUP);
    expect(reload).not.toHaveBeenCalled();
  });
});

describe('who may ask', () => {
  it.each([
    ['a content script of another page (same extension id)', { id: ID, url: 'https://evil.example/' }],
    ['another extension', { id: 'other', url: `${BASE}popup.html` }],
    ['no sender', undefined],
  ])('ignores %s', async (_n, sender) => {
    expect(sr.handle({ type: 'switch-changed', tabId: 1, host: 'a.example', popup: 'A' }, sender as never)).toBeUndefined();
    expect(sr.has(1)).toBe(false);
    await changed(1, 'a.example'); // an extension page marks the tab...
    expect(sr.handle({ type: 'switch-reload', tabId: 1, popup: 'A' }, sender as never)).toBeUndefined(); // ...which the others cannot reload
    expect(reload).not.toHaveBeenCalled();
    expect(sr.has(1)).toBe(true);
  });
  it('disconnects a port that is not an extension page, and ignores other ports and messages', async () => {
    const bad = port({ id: ID, url: 'https://evil.example/' });
    expect(sr.onConnect(bad)).toBe(true);
    expect(bad.disconnect).toHaveBeenCalled();
    const other = port(POPUP, 'logger');
    expect(sr.onConnect(port(POPUP, SWITCH_PORT))).toBe(false); // no popup id
    expect(sr.onConnect(other)).toBe(false);
    expect(other.disconnect).not.toHaveBeenCalled();
    expect(sr.handle({ type: 'tab-stats', tabId: 1 }, POPUP)).toBeUndefined();
    expect(sr.handle({ type: 'switch-changed', popup: 'A' }, POPUP)).toBeUndefined(); // no tab id
    expect(sr.handle({ type: 'switch-changed', tabId: 1, host: 'a.example' }, POPUP)).toBeUndefined(); // no popup id
  });
});

describe('one popup at a time', () => {
  it('closing a popup reloads only the tabs it changed', async () => {
    const a = port(POPUP, `${SWITCH_PORT}:A`); const b = port(POPUP, `${SWITCH_PORT}:B`);
    sr.onConnect(a); sr.onConnect(b);
    await changed(1, 'a.example', POPUP, 'A'); await changed(2, 'b.example', POPUP, 'B');
    a.close(); await flush();
    expect(reload.mock.calls).toEqual([[1, { bypassCache: true }]]);
    b.close(); await flush();
    expect(reload.mock.calls).toEqual([[1, { bypassCache: true }], [2, { bypassCache: true }]]);
  });
  it('a tab both popups changed is reloaded once', async () => {
    const a = port(POPUP, `${SWITCH_PORT}:A`); const b = port(POPUP, `${SWITCH_PORT}:B`);
    sr.onConnect(a); sr.onConnect(b);
    await changed(1, 'a.example', POPUP, 'A'); await changed(1, 'a.example', POPUP, 'B');
    a.close(); await flush(); b.close(); await flush();
    expect(reload).toHaveBeenCalledTimes(1);
  });
});

function memStore(init?: Pending) {
  let v = init;
  const set = vi.fn(async (p: Pending) => { v = JSON.parse(JSON.stringify(p)); });
  const store: PendingStore = { get: async () => v, set };
  return { store, set, value: () => v };
}
const mk = (store: PendingStore) => new SwitchReload({
  get: async (id) => { if (!(id in urls)) throw new Error('No tab'); return { id, url: urls[id]! }; },
  reload: reload as never,
}, ID, BASE, store);

describe('a background restart with the popup open', () => {
  it('keeps the pending set in the store as it changes and empties it after the reload', async () => {
    const m = memStore(); sr = mk(m.store);
    const p = port(); sr.onConnect(p);
    await changed(1, 'a.example');
    expect(m.value()).toEqual({ A: { 1: 'a.example' } });
    p.close(); await flush();
    expect(m.value()).toEqual({});
  });
  it('a restarted background still reloads the tab when the popup comes back and then closes', async () => {
    const m = memStore({ A: { 1: 'a.example' } }); sr = mk(m.store);
    vi.useFakeTimers();
    try {
      const done = sr.restore(3000);
      await vi.advanceTimersByTimeAsync(0); await done;
      const p = port(); sr.onConnect(p); // the popup's port is back within the grace
      await vi.advanceTimersByTimeAsync(5000);
      expect(reload).not.toHaveBeenCalled();
      p.close(); await vi.advanceTimersByTimeAsync(0);
      expect(reload.mock.calls).toEqual([[1, { bypassCache: true }]]);
    } finally { vi.useRealTimers(); }
  });
  it('flushes on restart when the popup is gone', async () => {
    const m = memStore({ A: { 1: 'a.example' }, B: { 2: 'b.example' } }); sr = mk(m.store);
    vi.useFakeTimers();
    try {
      const done = sr.restore(3000);
      await vi.advanceTimersByTimeAsync(0); await done;
      const b = port(POPUP, `${SWITCH_PORT}:B`); sr.onConnect(b); // only B is still showing
      await vi.advanceTimersByTimeAsync(3000);
      expect(reload.mock.calls).toEqual([[1, { bypassCache: true }]]);
      expect(m.value()).toEqual({ B: { 2: 'b.example' } });
    } finally { vi.useRealTimers(); }
  });
});

describe('the popup keeps its port', () => {
  it('opens the port again when the background goes away, and stops when the popup closes', () => {
    vi.useFakeTimers();
    try {
      const dis: (() => void)[] = [];
      const connect = vi.fn(() => ({ disconnect: vi.fn(), onDisconnect: { addListener: (f: () => void) => dis.push(f) } }));
      const stop = holdSwitchPort({ connect } as never, 'P', 100);
      expect(connect).toHaveBeenCalledWith({ name: `${SWITCH_PORT}:P` });
      dis[0]!(); vi.advanceTimersByTime(100);
      expect(connect).toHaveBeenCalledTimes(2);
      stop(); dis[1]!(); vi.advanceTimersByTime(1000);
      expect(connect).toHaveBeenCalledTimes(2);
    } finally { vi.useRealTimers(); }
  });
});
