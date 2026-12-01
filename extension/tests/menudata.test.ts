import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fakeBrowser } from 'wxt/testing/fake-browser';
import { loadMenu } from '../lib/menudata';

const NOTE = 'Switch Argus on and reload this page to use its commands.';
const tab = { id: 1, url: 'https://a.example/', cookieStoreId: 'firefox-container-1' };
let on: boolean | undefined;
let fetches: string[];
let sent: { type: string; storeId?: string }[];

beforeEach(() => {
  (globalThis as any).browser = fakeBrowser;
  fakeBrowser.reset();
  on = true; fetches = []; sent = [];
  const b: any = fakeBrowser;
  b.scripting = { executeScript: async () => [{ result: 'mdoc1' }] };
  b.runtime.sendMessage = async (m: { type: string; storeId?: string }) => {
    sent.push(m);
    if (m.type === 'interception') return { route: 'argus', enabled: true, on };
    if (m.type === 'bridge-status') return { connected: true, sid: 'sid' };
    return undefined;
  };
  vi.stubGlobal('fetch', async (u: string) => {
    fetches.push(u);
    return new Response(JSON.stringify({ commands: [], grants: [] }), { status: 200, headers: { 'content-type': 'application/json' } });
  });
  return fakeBrowser.storage.local.set({ argusUrl: 'https://argus.lan', token: 'tok' });
});

describe('loadMenu when Argus is off for the tab', () => {
  it('gives the note and fetches nothing when the tab is not served', async () => {
    on = false;
    expect(await loadMenu(tab)).toEqual({ kind: 'note', text: NOTE });
    expect(fetches).toEqual([]);
    expect(sent.find((m) => m.type === 'interception')?.storeId).toBe('firefox-container-1');
  });
  it('lists commands when the tab is served', async () => {
    const m = await loadMenu(tab);
    expect(m.kind).toBe('ok');
    expect(fetches.some((u) => u.includes('/ext/menu'))).toBe(true);
  });
  it('treats an answer without `on` as on', async () => {
    on = undefined;
    expect((await loadMenu(tab)).kind).toBe('ok');
  });
});
