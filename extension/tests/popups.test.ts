import { beforeEach, describe, expect, it, vi } from 'vitest';
import { Bridge, POPCHECK_TIMEOUT_MS } from '../lib/bridge';
import { ClickGuard, GuardScript, GUARD_MSG, GUARD_SCRIPT_ID, runGuard } from '../lib/popguard';
import { navKind, PopupWatch } from '../lib/popups';
import { reduce, emptyStats } from '../lib/stats';

interface T { id: number; url: string; active?: boolean; windowId: number; cookieStoreId?: string; incognito?: boolean }

function world(over: { tabs?: T[]; winTabs?: number; winType?: string } = {}) {
  let t = 1000;
  const tabs = new Map<number, T>();
  for (const x of over.tabs ?? [
    { id: 1, url: 'https://site-a.test/pu', active: false, windowId: 1 },
    { id: 2, url: 'https://pop.test/ad', active: true, windowId: 1 },
  ]) tabs.set(x.id, { ...x });
  const browser = {
    tabs: {
      get: vi.fn(async (id: number) => { const x = tabs.get(id); if (!x) throw new Error('gone'); return { ...x }; }),
      remove: vi.fn(async (id: number) => { tabs.delete(id); }),
      update: vi.fn(async (id: number, p: { url?: string }) => { const x = tabs.get(id)!; if (p.url) x.url = p.url; }),
    },
    windows: { get: vi.fn(async () => ({ type: over.winType ?? 'normal', tabs: Array.from({ length: over.winTabs ?? 2 }) })) },
    webNavigation: { getFrame: vi.fn(async (q: { tabId: number }) => ({ url: tabs.get(q.tabId)?.url })) },
  };
  const verdicts: { close: boolean }[] = [];
  const bridge = {
    connected: true,
    status() { return { connected: this.connected }; },
    reportPopup: vi.fn(async () => {}),
    popcheck: vi.fn(async () => { const v = verdicts.shift() ?? { close: true }; return v === null as any ? null : { id: 7, ...v }; }),
    popclosed: vi.fn(),
  };
  const guard = new ClickGuard(() => t);
  guard.onMessage(1, 0, { [GUARD_MSG]: 'hello' });
  const closed: number[] = [];
  const watch = new PopupWatch({ browser, bridge, guard, now: () => t, onClosed: (s) => closed.push(s) });
  return { tabs, browser, bridge, guard, watch, closed, verdicts, adv: (ms: number) => { t += ms; }, clock: () => t };
}
const create = (w: ReturnType<typeof world>, url = 'https://pop.test/ad') => w.watch.onCreated({ tabId: 2, sourceTabId: 1, url });
const commit = (w: ReturnType<typeof world>, tabId: number) => w.watch.onCommitted({ tabId, frameId: 0, url: w.tabs.get(tabId)!.url });
/** The opener navigates to the ad while the content opens in tab 2 (active). */
async function popunder(w: ReturnType<typeof world>, ad = 'https://ads.test/x') {
  w.tabs.set(2, { id: 2, url: 'https://site-a.test/content', active: true, windowId: 1 });
  await create(w, 'https://site-a.test/content');
  w.tabs.get(1)!.url = ad;
  await commit(w, 1);
}

describe('PopupWatch', () => {
  it('candidate_from_created_target', async () => {
    const w = world();
    await create(w);
    expect(w.bridge.reportPopup).toHaveBeenCalledWith('https://pop.test/ad', 1);
    await commit(w, 2);
    expect(w.bridge.popcheck).toHaveBeenCalledWith({ kind: 'popup', target: 'https://pop.test/ad', opener: 'https://site-a.test/pu', guarded: true });
  });

  it('ignores_non_http_opener', async () => {
    const w = world({ tabs: [{ id: 1, url: 'chrome://newtab/', windowId: 1 }, { id: 2, url: 'https://pop.test/', active: true, windowId: 1 }] });
    w.browser.webNavigation.getFrame.mockResolvedValue({ url: 'chrome://newtab/' });
    await create(w);
    await commit(w, 2);
    expect(w.bridge.popcheck).not.toHaveBeenCalled();
  });

  it('about_blank_then_navigate_reported_and_checked', async () => {
    const w = world();
    w.tabs.get(2)!.url = 'about:blank';
    await create(w, 'about:blank');
    await w.watch.onCommitted({ tabId: 2, frameId: 0, url: 'about:blank' });
    expect(w.bridge.popcheck).not.toHaveBeenCalled();
    w.watch.onBeforeNavigate({ tabId: 2, frameId: 0, url: 'https://pop.test/real' });
    expect(w.bridge.reportPopup).toHaveBeenCalledWith('https://pop.test/real', 1);
    w.tabs.get(2)!.url = 'https://pop.test/real';
    await commit(w, 2);
    expect(w.bridge.popcheck).toHaveBeenCalledTimes(1);
    expect(w.tabs.has(2)).toBe(false);
  });

  it('popup_closes_target_on_verdict', async () => {
    const w = world();
    await create(w);
    await commit(w, 2);
    expect(w.tabs.has(2)).toBe(false);
    expect(w.tabs.has(1)).toBe(true);
    expect(w.bridge.popclosed).toHaveBeenCalledWith(7, 'removed');
    expect(w.closed).toEqual([1]);
  });

  it('popunder_closes_opener_on_verdict', async () => {
    const w = world();
    await popunder(w);
    expect(w.bridge.popcheck).toHaveBeenLastCalledWith({ kind: 'popunder', target: 'https://site-a.test/content', opener: 'https://ads.test/x', opener_was: 'https://site-a.test/pu', nav: 'other', guarded: true });
    expect(w.tabs.has(1)).toBe(false);
    expect(w.tabs.has(2)).toBe(true);
    expect(w.bridge.popclosed).toHaveBeenCalledWith(7, 'removed');
    expect(w.closed).toEqual([2]);
  });

  it('no verdict (close:false) closes nothing', async () => {
    const w = world();
    w.verdicts.push({ close: false });
    await create(w);
    await commit(w, 2);
    expect(w.tabs.size).toBe(2);
    expect(w.bridge.popclosed).not.toHaveBeenCalled();
  });

  it('no_close_without_verdict_timeout', async () => {
    const w = world();
    w.bridge.popcheck.mockResolvedValue(null);
    await create(w);
    await commit(w, 2);
    expect(w.tabs.size).toBe(2);
    expect(w.bridge.popclosed).not.toHaveBeenCalled();
  });

  it('no_close_after_socket_drop', async () => {
    const w = world();
    w.bridge.popcheck.mockImplementation(async () => { w.bridge.connected = false; return { id: 7, close: true }; });
    await create(w);
    await commit(w, 2);
    expect(w.tabs.size).toBe(2);
  });

  it('kept_when_tab_moved', async () => {
    const w = world();
    w.bridge.popcheck.mockImplementation(async () => { w.tabs.get(2)!.url = 'https://other.test/'; return { id: 7, close: true }; });
    await create(w);
    await commit(w, 2);
    expect(w.tabs.has(2)).toBe(true);
    expect(w.bridge.popclosed).toHaveBeenCalledWith(7, 'kept', 'moved');
  });

  it('kept_when_tab_moved_fragment_only_still_closes', async () => {
    const w = world();
    w.bridge.popcheck.mockImplementation(async () => { w.tabs.get(2)!.url = 'https://pop.test/ad#x'; return { id: 7, close: true }; });
    await create(w);
    await commit(w, 2);
    expect(w.tabs.has(2)).toBe(false);
  });

  it('focus_is_not_a_condition', async () => {
    const w = world();
    // The opener (4) is in front, the content tab (3) is not: still closed.
    w.tabs.set(3, { id: 3, url: 'https://site-a.test/c2', active: false, windowId: 1 });
    w.tabs.set(4, { id: 4, url: 'https://site-a.test/pu2', active: true, windowId: 1 });
    w.guard.onMessage(4, 0, { [GUARD_MSG]: 'hello' });
    await w.watch.onCreated({ tabId: 3, sourceTabId: 4, url: 'https://site-a.test/c2' });
    w.tabs.get(4)!.url = 'https://ads.test/y';
    await w.watch.onCommitted({ tabId: 4, frameId: 0, url: 'https://ads.test/y' });
    expect(w.tabs.has(4)).toBe(false);
  });

  it('kept_after_10s', async () => {
    const w = world();
    await create(w);
    w.adv(10_001);
    await commit(w, 2);
    expect(w.bridge.popcheck).not.toHaveBeenCalled();
    expect(w.tabs.size).toBe(2);
    // A verdict that arrives after the window is ignored (guard presence at creation is not needed here).
    const w2 = world();
    w2.bridge.popcheck.mockImplementation(async () => { w2.adv(10_001); return { id: 7, close: true }; });
    await create(w2);
    await commit(w2, 2);
    expect(w2.tabs.size).toBe(2);
    expect(w2.bridge.popclosed).toHaveBeenCalledWith(7, 'kept', 'gone');
  });

  it('hash_change_extends', async () => {
    const w = world();
    await create(w);
    w.adv(9000); w.tabs.get(2)!.url = 'https://pop.test/ad#a'; w.watch.onUpdated(2, 'https://pop.test/ad#a');
    w.adv(9000); w.watch.onUpdated(1, 'https://site-a.test/pu#b');
    w.adv(9000);
    w.tabs.get(2)!.url = 'https://pop.test/ad';
    await w.watch.onCommitted({ tabId: 2, frameId: 0, url: 'https://pop.test/ad' }); // 27 s in, 9 s after the last URL change
    expect(w.bridge.popcheck).toHaveBeenCalledTimes(1);
  });

  it('title_update_does_not_extend', async () => {
    const w = world();
    await create(w);
    w.adv(6000); w.watch.onUpdated(2, undefined); w.adv(5000); w.watch.onUpdated(1, undefined);
    await commit(w, 2); // 11 s: status/title updates carry no url
    expect(w.bridge.popcheck).not.toHaveBeenCalled();
    expect(w.tabs.has(2)).toBe(true);
  });

  it('absolute_cap_60s', async () => {
    const w = world();
    await create(w);
    for (let i = 0; i < 7; i++) { w.adv(9000); w.watch.onUpdated(2, `https://pop.test/ad#${i}`); } // 63 s, always extended
    await commit(w, 2);
    expect(w.bridge.popcheck).not.toHaveBeenCalled();
    expect(w.tabs.has(2)).toBe(true);
  });

  it('one close per candidate', async () => {
    const w = world();
    await create(w);
    w.verdicts.push({ close: false });
    await commit(w, 2);
    await commit(w, 2); // same URL again: not asked twice
    expect(w.bridge.popcheck).toHaveBeenCalledTimes(1);
  });

  it('no_rate_limit: every verdict closes', async () => {
    const w = world();
    for (let i = 0; i < 8; i++) {
      w.tabs.set(10 + i, { id: 10 + i, url: `https://pop.test/${i}`, active: true, windowId: 1 });
      await w.watch.onCreated({ tabId: 10 + i, sourceTabId: 1, url: `https://pop.test/${i}` });
      await w.watch.onCommitted({ tabId: 10 + i, frameId: 0, url: `https://pop.test/${i}` });
    }
    expect([...w.tabs.keys()].filter((k) => k >= 10)).toHaveLength(0);
  });

  it('last_tab_blanked', async () => {
    const w = world({ winTabs: 1 });
    await create(w);
    await commit(w, 2);
    expect(w.tabs.get(2)!.url).toBe('about:blank');
    expect(w.browser.tabs.remove).not.toHaveBeenCalled();
    expect(w.bridge.popclosed).toHaveBeenCalledWith(7, 'blanked');
  });

  it('last tab of a popup window is removed', async () => {
    const w = world({ winTabs: 1, winType: 'popup' });
    await create(w);
    await commit(w, 2);
    expect(w.tabs.has(2)).toBe(false);
  });

  it('container_mismatch_kept', async () => {
    const w = world({ tabs: [
      { id: 1, url: 'https://site-a.test/pu', windowId: 1, cookieStoreId: 'firefox-container-1' },
      { id: 2, url: 'https://pop.test/ad', active: true, windowId: 1, cookieStoreId: 'firefox-default' },
    ] });
    await create(w);
    await commit(w, 2);
    expect(w.bridge.popcheck).not.toHaveBeenCalled();
    // The store changes between the check and the close: kept.
    const x = world();
    x.bridge.popcheck.mockImplementation(async () => { x.tabs.get(2)!.incognito = true; return { id: 7, close: true }; });
    await create(x);
    await commit(x, 2);
    expect(x.tabs.has(2)).toBe(true);
    expect(x.bridge.popclosed).toHaveBeenCalledWith(7, 'kept', 'moved');
  });

  it('never closes a non-http(s) or extension page', async () => {
    const w = world();
    await create(w);
    w.tabs.get(2)!.url = 'moz-extension://x/options.html';
    await commit(w, 2);
    expect(w.bridge.popcheck).not.toHaveBeenCalled();
    expect(w.tabs.size).toBe(2);
  });

  it('popclose_counts_on_survivor', () => {
    const m = reduce({ 5: emptyStats() }, { t: 'popclose', tabId: 5 });
    expect(m[5]!.blocked).toBe(1);
    expect(reduce({}, { t: 'popclose', tabId: 6 })[6]!.blocked).toBe(1);
  });
});

describe('click guard', () => {
  it('clicked_link_never_closed', async () => {
    const w = world();
    w.guard.onMessage(1, 0, { [GUARD_MSG]: 'click', href: 'http://pop.test/ad#frag' }); // scheme and fragment ignored
    await create(w);
    await commit(w, 2);
    expect(w.bridge.popcheck).toHaveBeenCalledWith(expect.objectContaining({ kind: 'popup', clicked: true }));
    expect(w.tabs.has(2)).toBe(true);
    expect(w.bridge.popclosed).toHaveBeenCalledWith(7, 'kept', 'clicked');
  });

  it('a clicked target is reported kept even when the verdict is close:false', async () => {
    const w = world();
    w.verdicts.push({ close: false });
    w.guard.onMessage(1, 0, { [GUARD_MSG]: 'click', href: 'https://pop.test/ad' });
    await create(w);
    await commit(w, 2);
    expect(w.bridge.popclosed).toHaveBeenCalledWith(7, 'kept', 'clicked');
    expect(w.tabs.has(2)).toBe(true);
  });

  it('unguarded_opener_never_closed', async () => {
    const w = world();
    w.guard.forget(1);
    await create(w);
    await commit(w, 2);
    expect(w.tabs.has(2)).toBe(true);
    expect(w.bridge.popclosed).toHaveBeenCalledWith(7, 'kept', 'unguarded');
  });

  it('opener navigation clears guard presence until the script says hello again', async () => {
    const w = world();
    w.guard.onNavigated(1);
    expect(w.guard.has(1)).toBe(false);
    w.guard.onMessage(1, 0, { [GUARD_MSG]: 'hello' });
    expect(w.guard.has(1)).toBe(true);
  });

  it('guard_entry_expires', async () => {
    const w = world();
    w.guard.onMessage(1, 0, { [GUARD_MSG]: 'click', href: 'https://pop.test/ad' });
    w.adv(6000); // the click is older than the window before the tab was created
    await create(w);
    await commit(w, 2);
    expect(w.tabs.has(2)).toBe(false);
    expect(w.bridge.popcheck).toHaveBeenCalledWith({ kind: 'popup', target: 'https://pop.test/ad', opener: 'https://site-a.test/pu', guarded: true });
  });

  it('subframe_click_counts', async () => {
    const w = world();
    w.guard.onMessage(1, 3, { [GUARD_MSG]: 'click', href: 'https://pop.test/ad' });
    await create(w);
    await commit(w, 2);
    expect(w.tabs.has(2)).toBe(true);
    // A subframe hello alone does not make the tab guarded.
    const g = new ClickGuard();
    g.onMessage(4, 2, { [GUARD_MSG]: 'hello' });
    expect(g.has(4)).toBe(false);
  });

  it('a click in the opener on the ad URL stops a pop-under close', async () => {
    const w = world();
    w.guard.onMessage(1, 0, { [GUARD_MSG]: 'click', href: 'https://ads.test/x' });
    await popunder(w);
    expect(w.bridge.popcheck).toHaveBeenLastCalledWith(expect.objectContaining({ kind: 'popunder', clicked: true }));
    expect(w.tabs.has(1)).toBe(true);
    expect(w.bridge.popclosed).toHaveBeenCalledWith(7, 'kept', 'clicked');
  });

  it('popunder_unguarded_kept and popunder_typed_navigation_kept', async () => {
    const w = world();
    w.guard.forget(1);
    await popunder(w);
    expect(w.bridge.popcheck).toHaveBeenLastCalledWith(expect.objectContaining({ kind: 'popunder', guarded: false }));
    expect(w.tabs.has(1)).toBe(true);
    expect(w.bridge.popclosed).toHaveBeenCalledWith(7, 'kept', 'unguarded');
    for (const [tt, q, nav] of [['typed', [], 'typed'], ['link', ['from_address_bar'], 'typed'], ['reload', [], 'reload'], ['link', ['forward_back'], 'history']] as const) {
      const x = world();
      x.tabs.set(2, { id: 2, url: 'https://site-a.test/content', active: true, windowId: 1 });
      await create(x, 'https://site-a.test/content');
      x.tabs.get(1)!.url = 'https://ads.test/x';
      await x.watch.onCommitted({ tabId: 1, frameId: 0, url: 'https://ads.test/x', transitionType: tt, transitionQualifiers: [...q] });
      expect(x.bridge.popcheck).toHaveBeenLastCalledWith(expect.objectContaining({ nav, guarded: true }));
      expect(x.tabs.has(1)).toBe(true);
      expect(x.bridge.popclosed).toHaveBeenCalledWith(7, 'kept', 'user');
    }
  });

  it('navKind maps transitions conservatively', () => {
    expect(navKind('link', ['client_redirect'])).toBe('link');
    expect(navKind('form_submit')).toBe('link');
    expect(navKind('auto_bookmark')).toBe('typed');
    expect(navKind('generated')).toBe('typed');
    expect(navKind(undefined)).toBe('other');
    expect(navKind('auto_toplevel')).toBe('other');
  });

  it('already-open http(s) tabs get the guard, once per frame set', async () => {
    const exec = vi.fn(async () => []);
    const g = new GuardScript({
      scripting: { getRegisteredContentScripts: async () => [], registerContentScripts: async () => {}, unregisterContentScripts: async () => {}, executeScript: exec },
      tabs: { query: vi.fn(async () => [{ id: 4 }, { id: 5 }, {}]) },
    });
    await g.sync(true);
    expect(g.sync(false)).toBeDefined();
    expect(exec).toHaveBeenCalledWith({ target: { tabId: 4, allFrames: true }, files: ['content-scripts/popup-guard.js'] });
    expect(exec).toHaveBeenCalledTimes(2);
  });

  it('a second injection into the same page does not double-report', () => {
    const win: any = { top: null, addEventListener: vi.fn() };
    win.top = win;
    const out = vi.fn();
    runGuard(win, out); runGuard(win, out);
    expect(out).toHaveBeenCalledTimes(1);
    expect(win.addEventListener).toHaveBeenCalledTimes(3);
  });

  it('reports only trusted clicks on links, passively', () => {
    const listeners: Record<string, [Function, any]> = {};
    const win: any = { top: null, addEventListener: (t: string, f: Function, o: any) => { listeners[t] = [f, o]; } };
    win.top = win;
    const out = vi.fn();
    runGuard(win, out);
    expect(out).toHaveBeenCalledWith({ [GUARD_MSG]: 'hello' });
    expect(Object.keys(listeners).sort()).toEqual(['auxclick', 'click', 'mousedown']);
    expect(listeners.click![1]).toEqual({ capture: true, passive: true });
    const a = { localName: 'a', href: 'https://x.test/l' };
    listeners.mousedown![0]({ isTrusted: false, composedPath: () => [a] });
    listeners.mousedown![0]({ isTrusted: true, composedPath: () => [{ localName: 'div' }] });
    expect(out).toHaveBeenCalledTimes(1);
    listeners.mousedown![0]({ isTrusted: true, composedPath: () => [{ localName: 'span' }, a] });
    expect(out).toHaveBeenLastCalledWith({ [GUARD_MSG]: 'click', href: 'https://x.test/l' });
    // a subframe does not say hello
    const sub: any = { top: {}, addEventListener() {} };
    const o2 = vi.fn();
    runGuard(sub, o2);
    expect(o2).not.toHaveBeenCalled();
  });

  it('GuardScript registers while connected and removes otherwise (no manifest change)', async () => {
    const reg: any[] = [];
    const scripting = {
      getRegisteredContentScripts: vi.fn(async () => reg.map((r) => ({ id: r.id }))),
      registerContentScripts: vi.fn(async (s: any[]) => { reg.push(...s); }),
      unregisterContentScripts: vi.fn(async () => { reg.length = 0; }),
    };
    const g = new GuardScript({ scripting });
    await g.sync(true);
    expect(scripting.registerContentScripts).toHaveBeenCalledWith([expect.objectContaining({ id: GUARD_SCRIPT_ID, allFrames: true, runAt: 'document_start', matches: ['http://*/*', 'https://*/*'] })]);
    await g.sync(false);
    expect(reg).toHaveLength(0);
  });
});

describe('Bridge popcheck', () => {
  class WS {
    static last: WS; sent: string[] = []; onopen: any; onmessage: any; onclose: any; onerror: any; binaryType = '';
    constructor(public url: string) { WS.last = this; }
    send(d: string) { this.sent.push(d); } close() {}
  }
  const SID = 'b'.repeat(32);
  async function up() {
    const b = new Bridge({ WebSocketCtor: WS as any, browser: { permissions: { getAll: async () => ({ origins: [] }), contains: async () => true }, storage: { local: { get: async () => ({}) } } }, getSettings: async () => ({ argusUrl: 'https://a.local', token: 't' }) });
    await b.connect();
    WS.last.onopen();
    WS.last.onmessage({ data: JSON.stringify({ t: 'welcome', sid: SID, v: 1 }) });
    await new Promise((r) => setTimeout(r, 5));
    return b;
  }
  const sent = () => WS.last.sent.map((s) => JSON.parse(s)).filter((m) => m.t === 'popcheck');
  const m = { kind: 'popup' as const, target: 'https://p.test/', opener: 'https://o.test/', guarded: true };
  beforeEach(() => { vi.useRealTimers(); });

  it('popverdict_resolves_by_id', async () => {
    const b = await up();
    const p = b.popcheck(m);
    const id = sent()[0].id;
    WS.last.onmessage({ data: JSON.stringify({ t: 'popverdict', id: id + 1, close: true }) }); // other id: ignored
    WS.last.onmessage({ data: JSON.stringify({ t: 'popverdict', id, close: true }) });
    expect(await p).toEqual({ id, close: true });
    b.popclosed(id, 'kept', 'clicked');
    expect(JSON.parse(WS.last.sent.at(-1)!)).toEqual({ t: 'popclosed', id, outcome: 'kept', why: 'clicked' });
    await b.stop();
  });

  it('times out to null after 1500 ms', async () => {
    const b = await up();
    vi.useFakeTimers();
    const p = b.popcheck(m);
    vi.advanceTimersByTime(POPCHECK_TIMEOUT_MS);
    expect(await p).toBeNull();
    vi.useRealTimers();
    await b.stop();
  });

  it('teardown resolves pending with null; oversize and non-http are dropped', async () => {
    const b = await up();
    const p = b.popcheck(m);
    await b.stop();
    expect(await p).toBeNull();
    const c = await up();
    const n = sent().length;
    expect(await c.popcheck({ ...m, target: 'https://p.test/' + 'a'.repeat(8200) })).toBeNull();
    expect(await c.popcheck({ ...m, opener: 'about:blank' })).toBeNull();
    expect(sent().length).toBe(n);
    await c.stop();
  });
});
