import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fakeBrowser } from 'wxt/testing/fake-browser';
import { loadMenu } from '../lib/menudata';

const NOTE = 'Switch Argus on and reload this page to use its commands.';
const tab = { id: 1, url: 'https://a.example/', cookieStoreId: 'firefox-container-1' };
const CMD = { script: 's', script_name: 'S', cmd: 'c', name: 'Do it', access_key: '', title: '', auto_close: false };
let inter: { route: string; enabled: boolean; on?: boolean };
let polling: boolean;
let fetches: string[];
let sent: { type: string; storeId?: string }[];

beforeEach(() => {
  (globalThis as any).browser = fakeBrowser;
  fakeBrowser.reset();
  inter = { route: 'argus', enabled: true, on: true }; polling = false; fetches = []; sent = [];
  const b: any = fakeBrowser;
  b.scripting = { executeScript: async () => [{ result: 'mdoc1' }] };
  b.runtime.sendMessage = async (m: { type: string; storeId?: string }) => {
    sent.push(m);
    if (m.type === 'interception') return inter;
    if (m.type === 'bridge-status') return { connected: true, sid: 'sid' };
    return undefined;
  };
  vi.stubGlobal('fetch', async (u: string) => {
    fetches.push(u);
    return new Response(JSON.stringify({ commands: [CMD], grants: [], polling }), { status: 200, headers: { 'content-type': 'application/json' } });
  });
  return fakeBrowser.storage.local.set({ argusUrl: 'https://argus.lan', token: 'tok' });
});

describe('loadMenu', () => {
  it('lists commands when the tab is served, and names the store to the background', async () => {
    const m = await loadMenu(tab);
    expect(m.kind).toBe('ok');
    expect(sent.find((x) => x.type === 'interception')?.storeId).toBe('firefox-container-1');
  });
  it('treats an answer without `on` as on', async () => {
    inter = { route: 'argus', enabled: true };
    expect((await loadMenu(tab)).kind).toBe('ok');
  });
  it('toggle off with a system route (reported as on by the background): commands', async () => {
    inter = { route: 'system', enabled: false, on: true };
    expect((await loadMenu(tab)).kind).toBe('ok');
  });
  it('toggle off, route unknown, page polling: commands', async () => {
    inter = { route: 'unknown', enabled: false, on: false };
    polling = true;
    const m = await loadMenu(tab);
    expect(m.kind).toBe('ok');
    expect(fetches.some((u) => u.includes('/ext/menu'))).toBe(true);
  });
  it('toggle off, route unknown, page not polling: the note', async () => {
    inter = { route: 'unknown', enabled: false, on: false };
    expect(await loadMenu(tab)).toEqual({ kind: 'note', text: NOTE });
  });
});
