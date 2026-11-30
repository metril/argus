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
    expect(w.bridge.reportPopup).toHaveBeenCalledWith('https://pop.test/ad', 1, false);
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
    expect(w.bridge.reportPopup).toHaveBeenCalledWith('https://pop.test/real', 1, false);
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

  it('unknown_profile_is_asked_again_on_retry_and_closes_then', async () => {
    const w = world();
    w.bridge.popcheck.mockResolvedValueOnce({ id: 7, close: false, unknown: true } as any);
    await create(w);
    await commit(w, 2);
    expect(w.tabs.size).toBe(2);
    expect(w.bridge.popcheck).toHaveBeenCalledTimes(1);
    w.bridge.popcheck.mockResolvedValueOnce({ id: 8, close: false, unknown: true } as any);
    await w.watch.retry(); // still not known: stays waiting
    expect(w.bridge.popcheck).toHaveBeenCalledTimes(2);
    expect(w.tabs.has(2)).toBe(true);
    await w.watch.retry(); // known now (default verdict: close)
    expect(w.bridge.popcheck).toHaveBeenCalledTimes(3);
    expect(w.tabs.has(2)).toBe(false);
    expect(w.bridge.popclosed).toHaveBeenCalledWith(7, 'removed');
    await w.watch.retry();
    expect(w.bridge.popcheck).toHaveBeenCalledTimes(3);
  });

  it('a_judged_pair_is_not_asked_again_by_retry', async () => {
    const w = world();
    w.verdicts.push({ close: false });
    await create(w);
    await commit(w, 2);
    await w.watch.retry();
    expect(w.bridge.popcheck).toHaveBeenCalledTimes(1);
    expect(w.tabs.has(2)).toBe(true);
  });

  it('no_answer_does_not_remember_the_question', async () => {
    const w = world();
    w.bridge.popcheck.mockResolvedValueOnce(null);
    await create(w);
    await commit(w, 2);
    expect(w.tabs.has(2)).toBe(true);
    await commit(w, 2);
    expect(w.bridge.popcheck).toHaveBeenCalledTimes(2);
    expect(w.tabs.has(2)).toBe(false);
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

  it('a second injection re-sends hello but adds no listeners', () => {
    const win: any = { top: null, addEventListener: vi.fn() };
    win.top = win;
    const out = vi.fn();
    runGuard(win, out); runGuard(win, out);
    expect(out).toHaveBeenCalledTimes(2);
    expect(out).toHaveBeenNthCalledWith(2, { [GUARD_MSG]: 'hello' });
    expect(win.addEventListener).toHaveBeenCalledTimes(6);
  });

  it('reports only trusted clicks on links, passively', () => {
    const listeners: Record<string, [Function, any]> = {};
    const win: any = { top: null, addEventListener: (t: string, f: Function, o: any) => { listeners[t] = [f, o]; } };
    win.top = win;
    const out = vi.fn();
    runGuard(win, out);
    expect(out).toHaveBeenCalledWith({ [GUARD_MSG]: 'hello' });
    expect(Object.keys(listeners).sort()).toEqual(['auxclick', 'click', 'keydown', 'mousedown', 'pointerdown', 'submit']);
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

const hello = { [GUARD_MSG]: 'hello' };
describe('guard presence across restarts and orderings', () => {
  it('restart: a re-sent hello from an already-injected page guards the tab without a commit', () => {
    const g = new ClickGuard(); // a fresh background forgot every tab
    expect(g.has(5)).toBe(false);
    g.onMessage(5, 0, hello, { id: 'D1', url: 'https://a.test/p' });
    expect(g.has(5)).toBe(true);
  });
  it('hello_before_commit (documentId): the commit of the same document keeps the guard', () => {
    const g = new ClickGuard();
    g.onMessage(5, 0, hello, { id: 'D2', url: 'https://a.test/p' });
    g.onNavigated(5, { id: 'D2', url: 'https://a.test/p' });
    expect(g.has(5)).toBe(true);
  });
  it('commit_before_hello: the commit clears, the hello restores', () => {
    const g = new ClickGuard();
    g.onMessage(5, 0, hello, { id: 'D1', url: 'https://a.test/p' });
    g.onNavigated(5, { id: 'D2', url: 'https://a.test/q' });
    expect(g.has(5)).toBe(false);
    g.onMessage(5, 0, hello, { id: 'D2', url: 'https://a.test/q' });
    expect(g.has(5)).toBe(true);
  });
  it('a commit of another document than the one that said hello clears the guard', () => {
    const g = new ClickGuard();
    g.onMessage(5, 0, hello, { id: 'D3', url: 'https://a.test/p' });
    g.onNavigated(5, { id: 'D4', url: 'https://a.test/p' });
    expect(g.has(5)).toBe(false);
  });
  it('firefox fallback (no documentId): keyed by the URL without its fragment', () => {
    const g = new ClickGuard();
    g.onMessage(5, 0, hello, { url: 'https://a.test/p#x' });
    g.onNavigated(5, { url: 'https://a.test/p' });
    expect(g.has(5)).toBe(true);
    g.onNavigated(5, { url: 'https://a.test/other' });
    expect(g.has(5)).toBe(false);
    g.onMessage(5, 0, hello, { url: 'https://a.test/other' });
    expect(g.has(5)).toBe(true);
  });
  it('disconnect resets what the guard knew; a re-greeting restores it', () => {
    const g = new ClickGuard();
    g.onMessage(5, 0, hello, { id: 'D1' });
    g.reset();
    expect(g.has(5)).toBe(false);
    g.onMessage(5, 0, hello, { id: 'D1' });
    expect(g.has(5)).toBe(true);
  });
  it('a re-injected script says hello through its own channel and the first listeners follow it', () => {
    const ls: Record<string, Function> = {};
    const win: any = { top: null, addEventListener: (t: string, f: Function) => { ls[t] = f; } };
    win.top = win;
    const first = vi.fn(), second = vi.fn();
    runGuard(win, first);
    runGuard(win, second);
    expect(second).toHaveBeenCalledWith(hello);
    ls.click!({ isTrusted: true, composedPath: () => [{ localName: 'a', href: 'https://x.test/l' }] });
    expect(second).toHaveBeenLastCalledWith({ [GUARD_MSG]: 'click', href: 'https://x.test/l' });
    expect(first).toHaveBeenCalledTimes(1);
  });
  it('uses monotonic time (performance.now) by default', () => {
    const spy = vi.spyOn(performance, 'now').mockReturnValue(100);
    const g = new ClickGuard();
    g.onMessage(5, 0, { [GUARD_MSG]: 'click', href: 'https://x.test/l' });
    spy.mockReturnValue(200);
    expect(g.clicked(5, 'https://x.test/l', 150)).toBe(true);
    spy.mockRestore();
  });
});

describe('pop-under clicked rule, nav kinds, fragments', () => {
  it('popunder_clicked_redirector_link_kept: the first URL of the opener navigation is the clicked href', async () => {
    const w = world();
    w.guard.onMessage(1, 0, { [GUARD_MSG]: 'click', href: 'https://redir.test/go?u=1' });
    w.tabs.set(2, { id: 2, url: 'https://site-a.test/content', active: true, windowId: 1 });
    await create(w, 'https://site-a.test/content');
    w.watch.onBeforeNavigate({ tabId: 1, frameId: 0, url: 'http://redir.test/go?u=1#f' });
    w.tabs.get(1)!.url = 'https://final.test/landing';
    await commit(w, 1);
    expect(w.bridge.popcheck).toHaveBeenLastCalledWith(expect.objectContaining({ kind: 'popunder', clicked: true }));
    expect(w.tabs.has(1)).toBe(true);
    expect(w.bridge.popclosed).toHaveBeenCalledWith(7, 'kept', 'clicked');
  });
  it('a first URL that is not a clicked link does not stop a real pop-under', async () => {
    const w = world();
    w.guard.onMessage(1, 0, { [GUARD_MSG]: 'click', href: 'https://elsewhere.test/other' });
    w.tabs.set(2, { id: 2, url: 'https://site-a.test/content', active: true, windowId: 1 });
    await create(w, 'https://site-a.test/content');
    w.watch.onBeforeNavigate({ tabId: 1, frameId: 0, url: 'https://ads.test/x' });
    w.tabs.get(1)!.url = 'https://ads.test/x';
    await commit(w, 1);
    expect(w.tabs.has(1)).toBe(false);
  });
  it('a navigation that started before the tab opened (long ago) does not count', async () => {
    const w = world();
    w.watch.onBeforeNavigate({ tabId: 1, frameId: 0, url: 'https://redir.test/go' });
    w.guard.onMessage(1, 0, { [GUARD_MSG]: 'click', href: 'https://redir.test/go' });
    w.adv(8000);
    w.tabs.set(2, { id: 2, url: 'https://site-a.test/content', active: true, windowId: 1 });
    await create(w, 'https://site-a.test/content');
    w.tabs.get(1)!.url = 'https://ads.test/x';
    await commit(w, 1);
    expect(w.tabs.has(1)).toBe(false);
  });
  it('the new tab own typed, reload and history commits are not judged as pop-ups', async () => {
    for (const [tt, q] of [['typed', []], ['reload', []], ['link', ['forward_back']]] as const) {
      const w = world();
      await create(w);
      await w.watch.onCommitted({ tabId: 2, frameId: 0, url: 'https://pop.test/ad', transitionType: tt, transitionQualifiers: [...q] });
      expect(w.bridge.popcheck).not.toHaveBeenCalled();
      expect(w.tabs.has(2)).toBe(true);
    }
    const w = world();
    await create(w);
    await w.watch.onCommitted({ tabId: 2, frameId: 0, url: 'https://pop.test/ad', transitionType: 'link' });
    expect(w.bridge.popcheck).toHaveBeenCalledTimes(1);
  });
  it('no fragment leaves the extension in a check', async () => {
    const w = world({ tabs: [{ id: 1, url: 'https://site-a.test/pu#secret', windowId: 1 }, { id: 2, url: 'https://pop.test/ad#t', active: true, windowId: 1 }] });
    await create(w, 'https://pop.test/ad#t');
    await commit(w, 2);
    expect(w.bridge.popcheck).toHaveBeenCalledWith({ kind: 'popup', target: 'https://pop.test/ad', opener: 'https://site-a.test/pu', guarded: true });
    const x = world();
    x.tabs.get(1)!.url = 'https://site-a.test/pu#h';
    await popunder(x, 'https://ads.test/x#y');
    expect(x.bridge.popcheck).toHaveBeenLastCalledWith(expect.objectContaining({ opener: 'https://ads.test/x', opener_was: 'https://site-a.test/pu' }));
  });
  it('windows run on the monotonic clock', async () => {
    const spy = vi.spyOn(performance, 'now').mockReturnValue(0);
    const w = world();
    const watch = new PopupWatch({ browser: w.browser, bridge: w.bridge, guard: w.guard });
    await watch.onCreated({ tabId: 2, sourceTabId: 1, url: 'https://pop.test/ad' });
    spy.mockReturnValue(11_000); // past the 10 s window
    await watch.onCommitted({ tabId: 2, frameId: 0, url: 'https://pop.test/ad' });
    expect(w.bridge.popcheck).not.toHaveBeenCalled();
    spy.mockRestore();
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

  it('unknown_verdict_is_passed_on_and_popretry_calls_the_hook', async () => {
    const hook = vi.fn();
    const b = new Bridge({ WebSocketCtor: WS as any, onPopRetry: hook, browser: { permissions: { getAll: async () => ({ origins: [] }), contains: async () => true }, storage: { local: { get: async () => ({}) } } }, getSettings: async () => ({ argusUrl: 'https://a.local', token: 't' }) });
    await b.connect();
    WS.last.onopen();
    WS.last.onmessage({ data: JSON.stringify({ t: 'welcome', sid: SID, v: 1 }) });
    await new Promise((r) => setTimeout(r, 5));
    const p = b.popcheck(m);
    const id = sent()[0].id;
    WS.last.onmessage({ data: JSON.stringify({ t: 'popverdict', id, close: false, unknown: true }) });
    expect(await p).toEqual({ id, close: false, unknown: true });
    WS.last.onmessage({ data: JSON.stringify({ t: 'popretry' }) });
    expect(hook).toHaveBeenCalledTimes(1);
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

  it('close_popups off (welcome or push): no popcheck is sent; the popup report still is', async () => {
    const b = await up();
    WS.last.onmessage({ data: JSON.stringify({ t: 'popups', on: false }) });
    const n = sent().length;
    expect(await b.popcheck(m)).toBeNull();
    expect(sent().length).toBe(n);
    WS.last.onmessage({ data: JSON.stringify({ t: 'popups', on: true }) });
    void b.popcheck(m);
    expect(sent().length).toBe(n + 1);
    await b.stop();
    const c = new Bridge({ WebSocketCtor: WS as any, browser: { permissions: { getAll: async () => ({ origins: [] }), contains: async () => true }, storage: { local: { get: async () => ({}) } } }, getSettings: async () => ({ argusUrl: 'https://a.local', token: 't' }) });
    await c.connect();
    WS.last.onopen();
    WS.last.onmessage({ data: JSON.stringify({ t: 'welcome', sid: SID, v: 1, close_popups: false }) });
    await new Promise((r) => setTimeout(r, 5));
    expect(await c.popcheck(m)).toBeNull();
    await c.stop();
  });

  it('fragments are stripped from every popcheck URL on the wire', async () => {
    const b = await up();
    void b.popcheck({ ...m, target: 'https://p.test/x#a', opener: 'https://o.test/y#b', opener_was: 'https://o.test/z#c' });
    expect(sent().at(-1)).toMatchObject({ target: 'https://p.test/x', opener: 'https://o.test/y', opener_was: 'https://o.test/z' });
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

const click = (href: string) => ({ [GUARD_MSG]: 'click', href });
function guardWin(extra: any = {}) {
  const ls: Record<string, Function> = {};
  let t = 5000;
  const win: any = { top: null, addEventListener: (n: string, f: Function) => { const prev = ls[n]; ls[n] = prev ? (e: any) => { prev(e); f(e); } : f; }, performance: { now: () => t }, ...extra };
  win.top = win;
  const out = vi.fn();
  runGuard(win, out);
  return { ls, out, win, adv: (ms: number) => { t += ms; } };
}
/** A real gesture: a trusted pointer or key event, as the browser delivers before a submit. */
const gest = (g: ReturnType<typeof guardWin>, type = 'mousedown') => g.ls[type]!({ isTrusted: true, composedPath: () => [{ localName: 'button' }] });

describe('clicked stays clicked, reconnects, clicks in the pop-up', () => {
  it('clicked_stays_clicked_while_pair_lives', async () => {
    const w = world();
    w.guard.onMessage(1, 0, click('https://ads.test/x'));
    w.tabs.set(2, { id: 2, url: 'https://site-a.test/content', active: true, windowId: 1 });
    await create(w, 'https://site-a.test/content');
    w.tabs.get(1)!.url = 'https://ads.test/x';
    await commit(w, 1);
    expect(w.tabs.has(1)).toBe(true);
    // the user browses in the new tab; the click is now older than every window
    w.adv(9000); w.tabs.get(2)!.url = 'https://site-a.test/content2'; await commit(w, 2);
    w.adv(9000); w.tabs.get(2)!.url = 'https://site-a.test/content3'; await commit(w, 2);
    expect(w.bridge.popcheck).toHaveBeenLastCalledWith(expect.objectContaining({ kind: 'popunder', clicked: true }));
    expect(w.tabs.has(1)).toBe(true);
    // a new opener URL needs its own click
    w.tabs.get(1)!.url = 'https://ads.test/y';
    await commit(w, 1);
    expect(w.tabs.has(1)).toBe(false);
  });
  it('a click older than the window with a different opener URL does not keep a pop-under', async () => {
    const w = world();
    w.guard.onMessage(1, 0, click('https://ads.test/x'));
    w.adv(20000);
    await popunder(w, 'https://ads.test/x');
    expect(w.tabs.has(1)).toBe(false);
  });
  it('a click elsewhere and an untrusted click do not keep a pop-under', async () => {
    const g = guardWin();
    listenerClick(g, { isTrusted: false, composedPath: () => [{ localName: 'a', href: 'https://ads.test/x' }] });
    expect(g.out).toHaveBeenCalledTimes(1); // hello only
    const w = world();
    w.guard.onMessage(1, 0, click('https://elsewhere.test/'));
    await popunder(w);
    expect(w.tabs.has(1)).toBe(false);
  });
  it('reconnect_never_closes_a_clicked_opener', async () => {
    const w = world();
    w.guard.onMessage(1, 0, click('https://ads.test/x'));
    w.tabs.set(2, { id: 2, url: 'https://site-a.test/content', active: true, windowId: 1 });
    await create(w, 'https://site-a.test/content');
    w.guard.reset(); // bridge dropped and came back
    w.tabs.get(1)!.url = 'https://ads.test/x';
    await commit(w, 1);
    expect(w.bridge.popcheck).toHaveBeenLastCalledWith(expect.objectContaining({ clicked: true }));
    expect(w.tabs.has(1)).toBe(true);
  });
  it('after a reconnect a candidate is guarded only once the guard says hello again', async () => {
    const w = world();
    w.tabs.set(2, { id: 2, url: 'https://site-a.test/content', active: true, windowId: 1 });
    await create(w, 'https://site-a.test/content');
    w.guard.reset();
    w.tabs.get(1)!.url = 'https://ads.test/x';
    await commit(w, 1);
    expect(w.bridge.popcheck).toHaveBeenLastCalledWith(expect.objectContaining({ guarded: false }));
    expect(w.tabs.has(1)).toBe(true);
  });
  it('click_inside_popup_keeps_it', async () => {
    const w = world();
    await create(w);
    w.guard.onMessage(2, 0, click('https://next.test/page'));
    w.tabs.get(2)!.url = 'https://next.test/page';
    await commit(w, 2);
    expect(w.bridge.popcheck).toHaveBeenLastCalledWith(expect.objectContaining({ kind: 'popup', clicked: true }));
    expect(w.tabs.has(2)).toBe(true);
  });
  it('a pop-up navigating without a click in it is still closed', async () => {
    const w = world();
    await create(w);
    w.guard.onMessage(2, 0, click('https://other.test/'));
    w.tabs.get(2)!.url = 'https://next.test/page';
    await commit(w, 2);
    expect(w.tabs.has(2)).toBe(false);
  });
});

function listenerClick(g: ReturnType<typeof guardWin>, ev: any) { g.ls.click!(ev); }

describe('what counts as a click', () => {
  it('area_link_counts', () => {
    const g = guardWin();
    listenerClick(g, { isTrusted: true, composedPath: () => [{ localName: 'area', href: 'https://map.test/z' }] });
    expect(g.out).toHaveBeenLastCalledWith(click('https://map.test/z'));
  });
  it('closed_shadow_click_keeps_opener', async () => {
    const g = guardWin();
    listenerClick(g, { isTrusted: true, composedPath: () => [{ localName: 'my-el', openOrClosedShadowRoot: {} }] }); // root visible, link position unknown
    expect(g.out).toHaveBeenLastCalledWith({ [GUARD_MSG]: 'click', unknown: true });
    listenerClick(g, { isTrusted: true, composedPath: () => [{ localName: 'div' }] }); // plain element: nothing
    expect(g.out).toHaveBeenCalledTimes(2);
    const w = world();
    w.guard.onMessage(1, 0, { [GUARD_MSG]: 'click', unknown: true });
    await popunder(w);
    expect(w.tabs.has(1)).toBe(true);
    expect(w.bridge.popclosed).toHaveBeenCalledWith(7, 'kept', 'clicked');
  });
  it('a closed root the browser exposes gives the exact href (Firefox property, Chrome dom API)', () => {
    const inner = { localName: 'span', closest: () => ({ localName: 'a', href: 'https://ads.test/x' }) };
    const root = { elementFromPoint: () => inner };
    const g = guardWin();
    listenerClick(g, { isTrusted: true, clientX: 3, clientY: 4, composedPath: () => [{ localName: 'x-ad', openOrClosedShadowRoot: root }] });
    expect(g.out).toHaveBeenLastCalledWith(click('https://ads.test/x'));
    const dom = { openOrClosedShadowRoot: vi.fn(() => root) };
    const win2: any = { top: null, addEventListener: (n: string, f: Function) => { (win2.ls ??= {})[n] = f; }, chrome: undefined };
    win2.top = win2;
    const out2 = vi.fn();
    runGuard({ window: win2, chrome: { dom }, addEventListener: win2.addEventListener, top: win2 } as any, out2);
    win2.ls.click({ isTrusted: true, clientX: 3, clientY: 4, composedPath: () => [{ localName: 'x-ad' }] });
    expect(dom.openOrClosedShadowRoot).toHaveBeenCalled();
    expect(out2).toHaveBeenLastCalledWith(click('https://ads.test/x'));
  });
  it('without any API a custom element hiding its content counts as an unknown link, a plain element does not', () => {
    const g = guardWin();
    listenerClick(g, { isTrusted: true, composedPath: () => [{ localName: 'x-ad' }] });
    expect(g.out).toHaveBeenLastCalledWith({ [GUARD_MSG]: 'click', unknown: true });
    listenerClick(g, { isTrusted: true, composedPath: () => [{ localName: 'div' }] });
    expect(g.out).toHaveBeenCalledTimes(2);
  });
  it('open shadow links are found through the composed path', () => {
    const g = guardWin();
    listenerClick(g, { isTrusted: true, composedPath: () => [{ localName: 'span' }, { localName: 'a', href: 'https://s.test/l' }, { localName: 'x-host' }] });
    expect(g.out).toHaveBeenLastCalledWith(click('https://s.test/l'));
  });
  it('form_submit_counts', async () => {
    const g = guardWin();
    const form = { localName: 'form', action: 'https://shop.test/buy' };
    g.ls.submit!({ isTrusted: false, composedPath: () => [form] });
    expect(g.out).toHaveBeenCalledTimes(1);
    gest(g, 'mousedown');
    g.ls.submit!({ isTrusted: true, composedPath: () => [form] });
    expect(g.out).toHaveBeenLastCalledWith({ [GUARD_MSG]: 'click', href: 'https://shop.test/buy', loose: true });
    g.ls.submit!({ isTrusted: true, submitter: { formAction: 'https://shop.test/alt' }, composedPath: () => [form] });
    expect(g.out).toHaveBeenLastCalledWith({ [GUARD_MSG]: 'click', href: 'https://shop.test/alt', loose: true });
    g.ls.submit!({ isTrusted: true, composedPath: () => [{ localName: 'form', action: {} }] });
    expect(g.out).toHaveBeenLastCalledWith({ [GUARD_MSG]: 'click', unknown: true, ago: 0 });
    // a GET form lands on action + query: still the clicked destination
    const w = world();
    w.guard.onMessage(1, 0, { [GUARD_MSG]: 'click', href: 'https://ads.test/x', loose: true });
    await popunder(w, 'https://ads.test/x?q=1');
    expect(w.tabs.has(1)).toBe(true);
  });
  it('enter_key_submit_counts', () => {
    const g = guardWin({ navigator: { userActivation: { isActive: true } } });
    gest(g, 'keydown');
    g.adv(40);
    g.ls.submit!({ isTrusted: true, composedPath: () => [{ localName: 'form', action: 'https://shop.test/buy' }] });
    expect(g.out).toHaveBeenLastCalledWith({ [GUARD_MSG]: 'click', href: 'https://shop.test/buy', loose: true });
  });
  it('scripted_request_submit_is_not_a_click', () => {
    const form = { localName: 'form', action: 'https://shop.test/buy' };
    // no gesture at all (trusted submit from requestSubmit)
    const g = guardWin();
    g.ls.submit!({ isTrusted: true, composedPath: () => [form] });
    expect(g.out).toHaveBeenCalledTimes(1);
    // userActivation says no
    const h = guardWin({ navigator: { userActivation: { isActive: false } } });
    gest(h);
    h.ls.submit!({ isTrusted: true, composedPath: () => [form] });
    expect(h.out).toHaveBeenCalledTimes(1);
    // a gesture older than 1 s
    const k = guardWin();
    gest(k); k.adv(1500);
    k.ls.submit!({ isTrusted: true, composedPath: () => [form] });
    expect(k.out).toHaveBeenCalledTimes(1);
    // an untrusted gesture does not count
    const u = guardWin();
    u.ls.mousedown!({ isTrusted: false, composedPath: () => [] });
    u.ls.submit!({ isTrusted: true, composedPath: () => [form] });
    expect(u.out).toHaveBeenCalledTimes(1);
  });
  it('scripted_button_click_submit_is_not_a_click', () => {
    // button.click() fires an untrusted click, then a trusted submit: no trusted gesture was seen
    const g = guardWin({ navigator: { userActivation: { isActive: false } } });
    g.ls.click!({ isTrusted: false, composedPath: () => [{ localName: 'button' }] });
    g.ls.submit!({ isTrusted: true, submitter: { formAction: 'https://ads.test/x' }, composedPath: () => [{ localName: 'form', action: 'https://ads.test/x' }] });
    expect(g.out).toHaveBeenCalledTimes(1);
  });
  it('a page looping requestSubmit cannot shield a script-opened pop-under', async () => {
    const g = guardWin();
    const w = world();
    for (let i = 0; i < 5; i++) {
      g.ls.submit!({ isTrusted: true, composedPath: () => [{ localName: 'form', action: {} }] });
      g.adv(1000);
    }
    expect(g.out).toHaveBeenCalledTimes(1); // hello only: nothing reaches the background
    await popunder(w);
    expect(w.tabs.has(1)).toBe(false);
  });
  it('an unreadable action after a real gesture records the wildcard dated from the gesture', () => {
    const g = guardWin();
    gest(g, 'keydown'); g.adv(300);
    g.ls.submit!({ isTrusted: true, composedPath: () => [{ localName: 'form', action: {} }] });
    expect(g.out).toHaveBeenLastCalledWith({ [GUARD_MSG]: 'click', unknown: true, ago: 300 });
    // the background dates the wildcard from the gesture
    const guard = new ClickGuard(() => 10_000);
    guard.onMessage(1, 0, { [GUARD_MSG]: 'click', unknown: true, ago: 300 });
    expect(guard.clicked(1, 'https://any.test/', 9_900)).toBe(true);
    expect(guard.clicked(1, 'https://any.test/', 20_000)).toBe(false);
  });
  it('a form submit to another path does not keep a pop-under', async () => {
    const w = world();
    w.guard.onMessage(1, 0, { [GUARD_MSG]: 'click', href: 'https://ads.test/other', loose: true });
    await popunder(w, 'https://ads.test/x?q=1');
    expect(w.tabs.has(1)).toBe(false);
  });
});

describe('the pop-up report carries the click evidence', () => {
  it('popup_report_says_clicked_for_a_pressed_link_only', async () => {
    const w = world();
    w.guard.onMessage(1, 0, click('https://pop.test/ad'));
    await create(w);
    expect(w.bridge.reportPopup).toHaveBeenLastCalledWith('https://pop.test/ad', 1, true);
    await w.watch.onCreated({ tabId: 3, sourceTabId: 1, url: 'https://pop.test/other' });
    expect(w.bridge.reportPopup).toHaveBeenLastCalledWith('https://pop.test/other', 1, false);
  });
  it('a form submit and an unknown-link click are clicked evidence too, a click in the pop-up covers its navigation', async () => {
    const w = world();
    w.guard.onMessage(1, 0, { [GUARD_MSG]: 'click', href: 'https://pop.test/ad?x=1', loose: true });
    await create(w, 'https://pop.test/ad?x=1');
    expect(w.bridge.reportPopup).toHaveBeenLastCalledWith('https://pop.test/ad?x=1', 1, true);
    w.guard.onMessage(2, 0, click('https://next.test/p'));
    w.watch.onBeforeNavigate({ tabId: 2, frameId: 0, url: 'https://next.test/p' });
    expect(w.bridge.reportPopup).toHaveBeenLastCalledWith('https://next.test/p', 1, true);
    const u = world();
    u.guard.onMessage(1, 0, { [GUARD_MSG]: 'click', unknown: true });
    await create(u);
    expect(u.bridge.reportPopup).toHaveBeenLastCalledWith('https://pop.test/ad', 1, true);
  });
});
